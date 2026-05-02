import json
import sys
import socket
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from ..constants import PORT, MULTICAST_GROUP
from ..crypto import ensure_cert, get_ssl_context_server, get_fingerprint
from ..network import get_local_ip, get_device_info
from ..utils import human_size

def cmd_receive(args):
    """Receives files (starts HTTP server)."""
    ensure_cert()
    output_dir = Path(getattr(args, 'output', '.'))
    output_dir.mkdir(parents=True, exist_ok=True)
    pin = getattr(args, 'pin', None)
    clean = getattr(args, 'clean', False)
    as_json = getattr(args, 'json', False)
    interactive_json = getattr(args, 'interactive_json', False)
    auto_accept = clean or (as_json and not interactive_json)  # interactive_json auto_accept etmesin

    sessions = {}  # sessionId → {files, tokens}
    _seen_devices = set()
    fingerprint = get_fingerprint()
    local_ip = get_local_ip()

    def emit(event: str, data: dict):
        """Unified output — human / clean / json modes."""
        if as_json or interactive_json:  # interactive_json'da da JSON yaz
            print(json.dumps({"event": event, **data}), flush=True)
        elif clean:
            if event == "saved":
                print(data["path"], flush=True)
            elif event == "text":
                print(data["text"], flush=True)
        else:
            if event == "ready":
                print(f"[*] Listening on https://{data['ip']}:{data['port']}")
                print(f"[*] Output directory: {data['output_dir']}")
                if data.get("pin"):
                    print(f"[*] PIN protection: enabled")
                print("[*] Press Ctrl+C to stop.\n")
            elif event == "device":
                print(f"\n[~] Device registered: {data['alias']} ({data['ip']})")
            elif event == "incoming":
                files_str = ", ".join(f"{f['name']} ({human_size(f['size'])})" for f in data["files"])
                print(f"\n[>] Incoming transfer from: {data['sender']} ({data['ip']})")
                print(f"    Files: {files_str}")
            elif event == "receiving":
                print(f"[+] Receiving {data['name']} ({human_size(data['size'])}) → {data['path']}")
            elif event == "saved":
                print(f"[✓] Saved: {data['path']}")
            elif event == "text":
                print(f"\n[✉] Text from {data['sender']}:\n{data['text']}")
            elif event == "cancelled":
                print(f"\n[!] Transfer cancelled by sender")

    class ReceiveHandler(BaseHTTPRequestHandler):
        def log_message(self, *a): pass

        def _send_json(self, code, data):
            body = json.dumps(data).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self):
            length = int(self.headers.get("Content-Length", 0))
            return json.loads(self.rfile.read(length))

        def do_GET(self):
            parsed = urlparse(self.path)
            if parsed.path == "/api/localsend/v2/info":
                self._send_json(200, get_device_info(download=False))
            else:
                self.send_response(404)
                self.end_headers()

        def do_POST(self):
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path == "/api/localsend/v2/register":
                body = self._read_json()
                fp = body.get("fingerprint", "?")
                if fp != self.server.fingerprint and fp not in self.server.seen_devices:
                    self.server.seen_devices.add(fp)
                    self.server.emit("device", {"alias": body.get("alias", "?"), "ip": self.client_address[0]})
                self._send_json(200, get_device_info())

            elif path == "/api/localsend/v2/prepare-upload":
                body = self._read_json()

                # PIN check
                if self.server.pin:
                    provided = qs.get("pin", [None])[0]
                    if provided != self.server.pin:
                        self._send_json(401, {"message": "PIN required"})
                        return

                sender_alias = body.get("info", {}).get("alias", "unknown")
                sender_ip = self.client_address[0]
                files = body.get("files", {})

                # Detect text message
                is_text = (
                    len(files) == 1
                    and list(files.values())[0].get("fileType", "").startswith("text/")
                )

                file_summaries = [{"name": v["fileName"], "size": v["size"]} for v in files.values()]
                self.server.emit("incoming", {"sender": sender_alias, "ip": sender_ip, "files": file_summaries, "is_text": is_text})

                if not self.server.auto_accept:
                    try:
                        if self.server.interactive_json:
                            prompt_data = {"event": "prompt", "message": "Accept? [y/N]"}
                            print(json.dumps(prompt_data), flush=True)
                            ans = sys.stdin.readline().strip().lower()
                        else:
                            ans = input("    Accept? [y/N] ").strip().lower()
                    except EOFError:
                        ans = "n"
                    if ans != "y":
                        self._send_json(403, {"message": "Rejected"})
                        return

                session_id = str(uuid.uuid4())
                token_map = {fid: str(uuid.uuid4()) for fid in files}
                self.server.sessions[session_id] = {
                    "files": files,
                    "tokens": token_map,
                    "sender": sender_alias,
                    "sender_ip": sender_ip,
                    "is_text": is_text,
                }

                self._send_json(200, {"sessionId": session_id, "files": token_map})

            elif path == "/api/localsend/v2/upload":
                qs = parse_qs(parsed.query)
                session_id = qs.get("sessionId", [None])[0]
                file_id    = qs.get("fileId",    [None])[0]
                token      = qs.get("token",     [None])[0]

                if not session_id or session_id not in self.server.sessions:
                    self.send_response(400); self.end_headers(); return

                sess = self.server.sessions[session_id]
                if file_id not in sess["tokens"] or sess["tokens"][file_id] != token:
                    self.send_response(403); self.end_headers(); return

                file_info = sess["files"][file_id]
                fname = file_info["fileName"]
                fsize = file_info["size"]
                is_text = sess.get("is_text", False)
                sender  = sess.get("sender", "?")
                length  = int(self.headers.get("Content-Length", fsize))

                # Read body
                received = 0
                chunks = []
                start = time.time()
                while received < length:
                    chunk = self.rfile.read(min(65536, length - received))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    received += len(chunk)
                    if not (self.server.clean or self.server.as_json or self.server.interactive_json):
                        pct = received / length * 100
                        elapsed = time.time() - start
                        speed = received / elapsed if elapsed > 0 else 0
                        print(f"\r  {pct:5.1f}%  {human_size(received)}/{human_size(length)}  {human_size(speed)}/s   ", end="", flush=True)

                raw = b"".join(chunks)

                if is_text:
                    text = raw.decode("utf-8", errors="replace")
                    self.server.emit("text", {"sender": sender, "text": text})
                else:
                    out_path = self.server.output_dir / fname
                    counter = 1
                    while out_path.exists():
                        stem = Path(fname).stem
                        suffix = Path(fname).suffix
                        out_path = self.server.output_dir / f"{stem}_{counter}{suffix}"
                        counter += 1

                    if not (self.server.clean or self.server.as_json or self.server.interactive_json):
                        self.server.emit("receiving", {"name": fname, "size": fsize, "path": str(out_path)})

                    out_path.write_bytes(raw)
                    if not (self.server.clean or self.server.as_json or self.server.interactive_json):
                        print()
                    self.server.emit("saved", {"name": fname, "path": str(out_path), "sender": sender, "size": fsize})

                self._send_json(200, {})

            elif path == "/api/localsend/v2/cancel":
                qs = parse_qs(parsed.query)
                session_id = qs.get("sessionId", [None])[0]
                if session_id in self.server.sessions:
                    del self.server.sessions[session_id]
                    self.server.emit("cancelled", {"session": session_id[:8]})
                self.send_response(200)
                self.end_headers()

            else:
                self.send_response(404)
                self.end_headers()

    class ReceiveHTTPServer(HTTPServer):
        allow_reuse_address = True
        def __init__(self, *args, **kwargs):
            self.fingerprint = kwargs.pop('fingerprint')
            self.seen_devices = kwargs.pop('seen_devices')
            self.sessions = kwargs.pop('sessions')
            self.emit = kwargs.pop('emit')
            self.output_dir = kwargs.pop('output_dir')
            self.pin = kwargs.pop('pin')
            self.clean = kwargs.pop('clean')
            self.as_json = kwargs.pop('as_json')
            self.auto_accept = kwargs.pop('auto_accept')
            self.interactive_json = kwargs.pop('interactive_json', False)
            super().__init__(*args, **kwargs)

    server = ReceiveHTTPServer(("", PORT), ReceiveHandler,
                                fingerprint=fingerprint,
                                seen_devices=_seen_devices,
                                sessions=sessions,
                                emit=emit,
                                output_dir=output_dir,
                                pin=pin,
                                clean=clean,
                                as_json=as_json,
                                auto_accept=auto_accept,
                                interactive_json=interactive_json)
    
    ssl_ctx = get_ssl_context_server()
    server.socket = ssl_ctx.wrap_socket(server.socket, server_side=True)

    def announce_loop():
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        msg = json.dumps({**get_device_info(), "announce": True}).encode()
        while True:
            try:
                sock.sendto(msg, (MULTICAST_GROUP, PORT))
            except Exception:
                pass
            time.sleep(5)

    ann_thread = threading.Thread(target=announce_loop, daemon=True)
    ann_thread.start()

    emit("ready", {
        "ip": local_ip,
        "port": PORT,
        "output_dir": str(output_dir.resolve()),
        "pin": bool(pin),
    })

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        if not (clean or as_json):
            print("\n[*] Stopped.")
