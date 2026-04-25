import socket
from .constants import PROTOCOL_VERSION, DEVICE_TYPE, PORT
from .crypto import get_fingerprint

def get_local_ip():
    """Returns the local IP address of the device."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
        except Exception:
            return "127.0.0.1"

def get_device_info(download=False):
    """Returns a dictionary containing device information for the LocalSend protocol."""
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
