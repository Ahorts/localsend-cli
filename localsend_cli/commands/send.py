import datetime
import hashlib
import json
import sys
import uuid
from pathlib import Path

import requests
import urllib3

from ..constants import PORT
from ..crypto import ensure_cert
from ..network import get_device_info
from ..utils import human_size, get_mime_type

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def cmd_send(args):
    """Sends files to a device."""
    ensure_cert()
    target_ip = args.target
    target_port = getattr(args, 'port', PORT)
    files = args.files
    clean = getattr(args, 'clean', False)
    as_json = getattr(args, 'json', False)

    def emit(event: str, data: dict):
        if as_json:
            print(json.dumps({"event": event, **data}), flush=True)
        elif clean:
            if event == "sent":
                print(data["path"], flush=True)
            elif event == "error":
                print(f"error: {data['message']}", file=sys.stderr, flush=True)
        else:
            if event == "preparing":
                print(f"[*] Preparing upload to {data['ip']}:{data['port']} ...")
            elif event == "session":
                print(f"[+] Session accepted: {data['session_id']}")
            elif event == "sending":
                print(f"[*] Sending {data['name']} ({human_size(data['size'])}) ...")
            elif event == "sent":
                print(f"  ✓ {data['name']}")
            elif event == "error":
                print(f"  ✗ {data['message']}")
            elif event == "done":
                print("[+] Done.")

    base_url = f"https://{target_ip}:{target_port}/api/localsend/v2"
    session = requests.Session()
    session.verify = False

    # Build file metadata
    file_meta = {}
    file_paths = {}
    for f in files:
        p = Path(f)
        if not p.exists():
            emit("error", {"message": f"File not found: {f}"})
            sys.exit(1)
        fid = str(uuid.uuid4())[:8]
        stat = p.stat()
        sha = hashlib.sha256(p.read_bytes()).hexdigest()
        file_meta[fid] = {
            "id": fid,
            "fileName": p.name,
            "size": stat.st_size,
            "fileType": get_mime_type(p.name),
            "sha256": sha,
            "metadata": {
                "modified": datetime.datetime.fromtimestamp(
                    stat.st_mtime, tz=datetime.timezone.utc
                ).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "accessed": datetime.datetime.fromtimestamp(
                    stat.st_atime, tz=datetime.timezone.utc
                ).strftime("%Y-%m-%dT%H:%M:%SZ"),
            },
        }
        file_paths[fid] = p

    payload = {"info": get_device_info(), "files": file_meta}

    emit("preparing", {"ip": target_ip, "port": target_port})
    try:
        r = session.post(f"{base_url}/prepare-upload", json=payload, timeout=10)
    except requests.exceptions.ConnectionError as e:
        emit("error", {"message": f"Connection failed: {e}"})
        sys.exit(1)

    if r.status_code == 403:
        emit("error", {"message": "Transfer rejected by receiver"})
        sys.exit(1)
    elif r.status_code == 204:
        emit("error", {"message": "Receiver says nothing to transfer (204)"})
        sys.exit(0)
    elif r.status_code != 200:
        emit("error", {"message": f"prepare-upload failed: HTTP {r.status_code} — {r.text}"})
        sys.exit(1)

    resp = r.json()
    session_id = resp["sessionId"]
    tokens = resp["files"]

    emit("session", {"session_id": session_id, "ip": target_ip, "port": target_port})

    for fid, token in tokens.items():
        p = file_paths[fid]
        name = file_meta[fid]["fileName"]
        size = file_meta[fid]["size"]
        url = f"{base_url}/upload?sessionId={session_id}&fileId={fid}&token={token}"

        emit("sending", {"name": name, "size": size, "path": str(p)})

        file_data = p.read_bytes()
        r2 = session.post(
            url,
            data=file_data,
            timeout=300,
            headers={
                "Content-Type": "application/octet-stream",
                "Content-Length": str(size),
            },
        )
        if r2.status_code == 200:
            emit("sent", {"name": name, "path": str(p), "size": size, "ip": target_ip})
        else:
            emit("error", {"message": f"HTTP {r2.status_code}: {r2.text[:80]}", "name": name})

    emit("done", {"ip": target_ip})
