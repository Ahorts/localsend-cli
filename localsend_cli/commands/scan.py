import json
import socket
import struct
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from ..constants import MULTICAST_GROUP, PORT
from ..crypto import ensure_cert, get_fingerprint, get_ssl_context_server
from ..network import get_device_info

class RegisterHandler(BaseHTTPRequestHandler):
    """Handles POST requests to /register for device discovery."""
    def log_message(self, *a): pass
    def do_POST(self):
        if "/register" in self.path:
            try:
                length = int(self.headers.get("Content-Length", 0))
                raw_body = self.rfile.read(length)
                body = json.loads(raw_body)
                fp = body.get("fingerprint", "")
                
                # Use server attributes instead of closures for robustness
                if fp and fp != self.server.own_fingerprint:
                    with self.server.register_lock:
                        ip = self.client_address[0]
                        self.server.found_devices[fp] = {**body, "_ip": ip}
                
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b"{}")
            except Exception:
                self.send_response(400)
                self.end_headers()

class ScanHTTPServer(HTTPServer):
    """Custom HTTPServer specifically for scan discovery state."""
    allow_reuse_address = True
    def __init__(self, server_address, RequestHandlerClass, own_fingerprint, found_devices, register_lock):
        self.own_fingerprint = own_fingerprint
        self.found_devices = found_devices
        self.register_lock = register_lock
        super().__init__(server_address, RequestHandlerClass)

def cmd_scan(args):
    """Discovers LocalSend devices on the network."""
    ensure_cert()
    found = {}
    timeout = getattr(args, 'timeout', 5)
    fingerprint = get_fingerprint()
    clean = getattr(args, 'clean', False)
    as_json = getattr(args, 'json', False)

    # UDP sending socket
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    sock.settimeout(timeout)

    announce = {**get_device_info(), "announce": True}

    # UDP listening socket
    listen_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    except AttributeError:
        pass
    listen_sock.bind(("", PORT))
    
    # Standard ip_mreq structure is 8 bytes: 4 bytes group address, 4 bytes interface address
    mreq = struct.pack("4s4s", socket.inet_aton(MULTICAST_GROUP), socket.inet_aton("0.0.0.0"))
    listen_sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
    listen_sock.settimeout(timeout)

    register_lock = threading.Lock()
    ssl_ctx = get_ssl_context_server()
    
    try:
        reg_server = ScanHTTPServer(("", PORT), RegisterHandler, 
                                   own_fingerprint=fingerprint, 
                                   found_devices=found, 
                                   register_lock=register_lock)
        reg_server.socket = ssl_ctx.wrap_socket(reg_server.socket, server_side=True)
    except Exception as e:
        if not (clean or as_json):
            print(f"[-] Failed to start HTTP discovery server: {e}")
        # We can continue without HTTP if needed, but it's better to fail or warn
        reg_server = None

    if reg_server:
        reg_thread = threading.Thread(target=reg_server.serve_forever, daemon=True)
        reg_thread.start()

    try:
        if not (clean or as_json):
            print(f"[*] Sending multicast announcement to {MULTICAST_GROUP}:{PORT} ...")
        sock.sendto(json.dumps(announce).encode(), (MULTICAST_GROUP, PORT))

        if not (clean or as_json):
            print(f"[*] Listening for {timeout}s...\n")

        def udp_listen():
            while True:
                try:
                    data, addr = listen_sock.recvfrom(4096)
                    msg = json.loads(data.decode())
                    fp = msg.get("fingerprint", "")
                    if fp and fp != fingerprint and not msg.get("announce", False):
                        with register_lock:
                            found[fp] = {**msg, "_ip": addr[0]}
                except socket.timeout:
                    break
                except Exception:
                    continue # Ignore bad packets

        udp_thread = threading.Thread(target=udp_listen, daemon=True)
        udp_thread.start()
        udp_thread.join(timeout)
    finally:
        if reg_server:
            reg_server.shutdown()
            reg_server.server_close()
        sock.close()
        listen_sock.close()

    if not found:
        if not (clean or as_json):
            print("[-] No devices found.")
        return

    if as_json:
        for fp, d in found.items():
            print(json.dumps({
                "alias": d.get("alias", "?"),
                "ip": d.get("_ip", "?"),
                "type": d.get("deviceType", "?"),
                "model": d.get("deviceModel", "?"),
                "download": d.get("download", False),
                "port": d.get("port", PORT),
            }), flush=True)
    elif clean:
        for fp, d in found.items():
            print(d.get("_ip", "?"), flush=True)
    else:
        print(f"{'Alias':<30} {'IP':<18} {'Type':<12} {'Model':<15} {'DL':>4}")
        print("─" * 82)
        for _, d in sorted(found.items(), key=lambda x: x[1].get('alias', '')):
            dl = "✓" if d.get("download") else "✗"
            print(f"{d.get('alias','?'):<30} {d.get('_ip','?'):<18} {d.get('deviceType','?'):<12} {d.get('deviceModel','?'):<15} {dl:>4}")
