# firewalllzzzzz - Scapy-based Firewall Simulator
Author: Amrutha Venkata Krishnan

Simulates a firewall using Scapy. Supports:
- Live sniffing (--live --iface)
- Offline pcap reading (--pcap file.pcap)
- Legacy text file simulation (--test packets/tcp.txt)

Rules are stored in INI files (rules/inbound.ini, rules/outbound.ini).

## Setup

1. Install Python 3.8+
2. Create virtual environment
   python3 -m venv venv
   source venv/bin/activate   # Windows: .\venv\Scripts\Activate.ps1
3. Install dependencies
   pip install -r requirements.txt

## Usage

- Live sniffing:
  sudo python main.py --live --iface eth0

- Offline pcap:
  python main.py --pcap samples/example.pcap

- Legacy text mode:
  python main.py --test packets/tcp.txt
