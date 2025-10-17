import configparser
import ipaddress
from scapy.all import sniff, rdpcap, IP, TCP, UDP
import os

class Firewall:
    def __init__(self, inbound_rules_file, outbound_rules_file):
        self.base_dir = os.path.dirname(os.path.abspath(__file__))  # src/
        self.inbound_rules = self.load_rules(os.path.join(self.base_dir, "..", inbound_rules_file))
        self.outbound_rules = self.load_rules(os.path.join(self.base_dir, "..", outbound_rules_file))

    def load_rules(self, filepath):
        cfg = configparser.ConfigParser()
        cfg.read(filepath)
        rules = []
        for section in cfg.sections():
            r = dict(cfg.items(section))
            r['protocol'] = r.get('protocol', '').lower()
            r['action'] = r.get('action', 'ACCEPT').upper()
            rules.append(r)
        return rules

    def match_ip(self, ip_str, rule_ip):
        if not rule_ip or rule_ip.strip() in ("*", "0.0.0.0/0"):
            return True
        try:
            net = ipaddress.ip_network(rule_ip, strict=False)
            return ipaddress.ip_address(ip_str) in net
        except ValueError:
            return ip_str == rule_ip

    def match_rule(self, pkt_info, rule):
        prot = rule.get('protocol', '')
        if prot and prot != '' and prot not in ('*', pkt_info.get('protocol', '')):
            return False
        if 'src' in rule and rule['src']:
            if not self.match_ip(pkt_info.get('src', ''), rule['src']):
                return False
        if 'dst' in rule and rule['dst']:
            if not self.match_ip(pkt_info.get('dst', ''), rule['dst']):
                return False
        if 'dst_port' in rule and rule['dst_port']:
            try:
                if int(rule['dst_port']) != int(pkt_info.get('dport', -1)):
                    return False
            except ValueError:
                return False
        return True

    def decide(self, pkt_info):
        for rule in self.inbound_rules:
            if self.match_rule(pkt_info, rule):
                return rule.get('action', 'ACCEPT')
        for rule in self.outbound_rules:
            if self.match_rule(pkt_info, rule):
                return rule.get('action', 'ACCEPT')
        return "REJECT"

    def handle_packet(self, scapy_pkt):
        pkt_info = {"protocol": "", "src": "", "dst": "", "sport": None, "dport": None}
        if IP in scapy_pkt:
            ip = scapy_pkt[IP]
            pkt_info["src"] = ip.src
            pkt_info["dst"] = ip.dst
            if TCP in scapy_pkt:
                pkt_info["protocol"] = "tcp"
                pkt_info["sport"] = scapy_pkt[TCP].sport
                pkt_info["dport"] = scapy_pkt[TCP].dport
            elif UDP in scapy_pkt:
                pkt_info["protocol"] = "udp"
                pkt_info["sport"] = scapy_pkt[UDP].sport
                pkt_info["dport"] = scapy_pkt[UDP].dport
            else:
                pkt_info["protocol"] = str(ip.proto)
        else:
            return
        action = self.decide(pkt_info)
        print(f"{pkt_info['protocol'].upper():4} {pkt_info['src']:20} -> {pkt_info['dst']:20} :{pkt_info['dport']:5} => {action}")

    def sniff_live(self, iface):
        sniff(iface=iface, prn=self.handle_packet, store=False)

    def process_pcap(self, pcap_file):
        pkts = rdpcap(pcap_file)
        for p in pkts:
            self.handle_packet(p)

    def test_packets(self, txtfile):
        if not os.path.exists(txtfile):
            print("Test file not found:", txtfile)
            return
        with open(txtfile) as f:
            for line in f:
                s = line.strip()
                if not s:
                    continue
                lower = s.lower()
                pkt_info = {"protocol": "", "src": "", "dst": "", "sport": None, "dport": None}
                if "tcp" in lower:
                    pkt_info["protocol"] = "tcp"
                elif "udp" in lower:
                    pkt_info["protocol"] = "udp"
                for token in s.split():
                    if token.startswith("src="):
                        pkt_info["src"] = token.split("=",1)[1]
                    if token.startswith("dst="):
                        pkt_info["dst"] = token.split("=",1)[1]
                    if token.startswith("dport=") or token.startswith("dst_port="):
                        pkt_info["dport"] = int(token.split("=",1)[1])
                action = self.decide(pkt_info)
                print(f"{pkt_info['protocol'].upper():4} {pkt_info['src']:20} -> {pkt_info['dst']:20} :{str(pkt_info['dport']):5} => {action}")
