from pathlib import Path

MULTICAST_GROUP = "224.0.0.167"
PORT = 53317
PROTOCOL_VERSION = "2.0"
DEVICE_TYPE = "headless"
CERT_FILE = Path.home() / ".config" / "localsend-cli" / "cert.pem"
KEY_FILE  = Path.home() / ".config" / "localsend-cli" / "key.pem"
