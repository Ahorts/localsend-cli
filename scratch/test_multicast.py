import socket
import json
import struct
import threading
import sys
from pathlib import Path

# Original-like constants
MULTICAST_GROUP = "224.0.0.167"
PORT = 53317

def test_multicast():
    print(f"[*] Testing multicast send/recv on {MULTICAST_GROUP}:{PORT}...")
    
    # Receiver
    recv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    recv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        recv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    except AttributeError:
        pass
    recv_sock.bind(("", PORT))
    
    mreq = struct.pack("4sL", socket.inet_aton(MULTICAST_GROUP), socket.INADDR_ANY)
    recv_sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
    recv_sock.settimeout(2)
    
    received = []
    def do_recv():
        try:
            data, addr = recv_sock.recvfrom(1024)
            received.append((data, addr))
            print(f"[+] Received: {data} from {addr}")
        except Exception as e:
            print(f"[-] Recv error: {e}")
            
    t = threading.Thread(target=do_recv)
    t.start()
    
    # Sender
    send_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    send_sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    
    payload = b'{"test": true}'
    print(f"[*] Sending payload...")
    send_sock.sendto(payload, (MULTICAST_GROUP, PORT))
    
    t.join(3)
    if received:
        print("[SUCCESS] Multicast works!")
    else:
        print("[FAILURE] Multicast did not work.")
    
    recv_sock.close()
    send_sock.close()

if __name__ == "__main__":
    test_multicast()
