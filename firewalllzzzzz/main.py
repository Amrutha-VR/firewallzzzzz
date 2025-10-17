#!/usr/bin/env python3
import argparse
from src.firewall import Firewall

def main():
    parser = argparse.ArgumentParser(description="firewalllzzzzz - Scapy-based firewall simulator")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--live", action="store_true", help="sniff live on interface (requires root)")
    group.add_argument("--pcap", help="read packets from pcap file")
    group.add_argument("--test", help="read packets from a text file (legacy)")
    parser.add_argument("--iface", help="interface to sniff on (for --live)")
    parser.add_argument("--inbound", default="rules/inbound.ini")
    parser.add_argument("--outbound", default="rules/outbound.ini")
    args = parser.parse_args()

    fw = Firewall(args.inbound, args.outbound)

    if args.live:
        if not args.iface:
            print("For live sniffing provide --iface INTERFACE (e.g., eth0).")
            return
        print(f"[+] Sniffing live on {args.iface} (press Ctrl-C to stop)...")
        fw.sniff_live(args.iface)
    elif args.pcap:
        print(f"[+] Reading pcap: {args.pcap}")
        fw.process_pcap(args.pcap)
    else:
        print(f"[+] Running text test: {args.test}")
        fw.test_packets(args.test)

if __name__ == "__main__":
    main()
