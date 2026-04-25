#!/usr/bin/env python3
"""
localsend-cli — LocalSend protocol v2 CLI
Original code provided by user.
"""

import argparse
import hashlib
import json
import os
import socket
import ssl
import struct
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import requests
import urllib3
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import datetime

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ── Constants ──────────────────────────────────────────────────────────────────
MULTICAST_GROUP = "224.0.0.167"
PORT = 53317
PROTOCOL_VERSION = "2.0"
DEVICE_TYPE = "headless"
CERT_FILE = Path.home() / ".config" / "localsend-cli" / "cert.pem"
KEY_FILE  = Path.home() / ".config" / "localsend-cli" / "key.pem"


# ── TLS cert generation ────────────────────────────────────────────────────────
def ensure_cert():
    CERT_FILE.parent.mkdir(parents=True, exist_ok=True)
    if CERT_FILE.exists() and KEY_FILE.exists():
        return
    print("[*] Generating self-signed certificate...")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localsend-cli")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
        .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=3650))
        .sign(key, hashes.SHA256())
    )
    CERT_FILE.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    KEY_FILE.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ))
    print(f"[+] Cert saved to {CERT_FILE}")


def get_fingerprint():
    ensure_cert()
    cert_data = CERT_FILE.read_bytes()
    from cryptography.x509 import load_pem_x509_certificate
    cert = load_pem_x509_certificate(cert_data)
    return cert.fingerprint(hashes.SHA256()).hex()


def get_ssl_context_server():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT_FILE, KEY_FILE)
    return ctx


def get_ssl_context_client():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


# ── Device info ────────────────────────────────────────────────────────────────
def get_local_ip():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
        except Exception:
            return "127.0.0.1"


def device_info(download=False):
    return {
        "alias": f"localsend-cli@{socket.gethostname()}",
        "version": PROTOCOL_VERSION,
        "deviceModel": "Linux",
        "deviceType": DEVICE_TYPE,
        "fingerprint": get_fingerprint(),
        "port": PORT,
        "protocol": "https",
        "download": download,
    }


# ── SCAN ───────────────────────────────────────────────────────────────────────
def cmd_scan(args):
    ensure_cert()
    found = {}
    timeout = getattr(args, 'timeout', 5)
    fingerprint = get_fingerprint()
    clean = getattr(args, 'clean', False)
    as_json = getattr(args, 'json', False)

    # UDP multicast announce
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    sock.settimeout(timeout)

    announce = {**device_info(), "announce": True}

    # Also listen for UDP responses
    listen_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    listen_sock.bind(("", PORT))
    mreq = struct.pack("4sL", socket.inet_aton(MULTICAST_GROUP), socket.INADDR_ANY)
    listen_sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
    listen_sock.settimeout(timeout)

    # Mini HTTP server to catch /register POSTs
    register_lock = threading.Lock()

    class RegisterHandler(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_POST(self):
            if "/register" in self.path:
                length = int(self.headers.get("Content-Length", 0))
                body = json.loads(self.rfile.read(length))
                fp = body.get("fingerprint", "")
                if fp != fingerprint:
                    with register_lock:
                        ip = self.client_address[0]
                        found[fp] = {**body, "_ip": ip}
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"{}")

    ssl_ctx = get_ssl_context_server()
    reg_server = HTTPServer(("", PORT), RegisterHandler)
    reg_server.allow_reuse_address = True
    reg_server.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    reg_server.socket = ssl_ctx.wrap_socket(reg_server.socket, server_side=True)
    reg_thread = threading.Thread(target=reg_server.serve_forever, daemon=True)
    reg_thread.start()

    try:
        if not (clean or as_json):
            print(f"[*] Sending multicast announcement to {MULTICAST_GROUP}:{PORT} ...")
        sock.sendto(json.dumps(announce).encode(), (MULTICAST_GROUP, PORT))

        if not (clean or as_json):
            print(f"[*] Listening for {timeout}s...\n")

        # Listen for UDP responses too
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
                    break

        udp_thread = threading.Thread(target=udp_listen, daemon=True)
        udp_thread.start()
        udp_thread.join(timeout)
    finally:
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
        for fp, d in found.items():
            dl = "✓" if d.get("download") else "✗"
            print(f"{d.get('alias','?'):<30} {d.get('_ip','?'):<18} {d.get('deviceType','?'):<12} {d.get('deviceModel','?'):<15} {dl:>4}")

def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")
    p_scan = sub.add_parser("scan")
    p_scan.add_argument("--timeout", type=int, default=5)
    p_scan.add_argument("--clean", action="store_true")
    p_scan.add_argument("--json", action="store_true")
    args = parser.parse_args()
    if args.cmd == "scan":
        cmd_scan(args)

if __name__ == "__main__":
    main()
