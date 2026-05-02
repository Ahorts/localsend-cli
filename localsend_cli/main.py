import argparse
from .constants import PORT
from .commands.scan import cmd_scan
from .commands.send import cmd_send
from .commands.receive import cmd_receive

def main():
    parser = argparse.ArgumentParser(
        prog="localsend-cli",
        description="LocalSend protocol v2 CLI — scan / send / receive",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    # scan
    p_scan = sub.add_parser("scan", help="Discover LocalSend devices on the network")
    p_scan.add_argument("--timeout", type=int, default=5, help="Scan duration in seconds (default: 5)")
    p_scan.add_argument("--clean", action="store_true", help="Print only IPs, one per line")
    p_scan.add_argument("--json", action="store_true", help="JSON output, one object per device")

    # send
    p_send = sub.add_parser("send", help="Send files to a device")
    p_send.add_argument("target", help="Target IP address")
    p_send.add_argument("files", nargs="+", help="Files to send")
    p_send.add_argument("--port", type=int, default=PORT, help=f"Target port (default: {PORT})")
    p_send.add_argument("--clean", action="store_true", help="Minimal output")
    p_send.add_argument("--json", action="store_true", help="JSON output")

    # receive
    p_recv = sub.add_parser("receive", help="Receive files (starts HTTP server)")
    p_recv.add_argument("--output", default=".", help="Output directory (default: current dir)")
    p_recv.add_argument("--pin", default=None, help="Require PIN from sender")
    p_recv.add_argument("--clean", action="store_true", help="Minimal output: print only saved paths / received text")
    p_recv.add_argument("--json", action="store_true", help="JSON output: one JSON object per event on stdout")
    p_recv.add_argument('--interactive-json', action='store_true', 
        help='JSON output with interactive prompt (for automation)')

    args = parser.parse_args()

    if args.cmd == "scan":
        cmd_scan(args)
    elif args.cmd == "send":
        cmd_send(args)
    elif args.cmd == "receive":
        cmd_receive(args)

if __name__ == "__main__":
    main()
