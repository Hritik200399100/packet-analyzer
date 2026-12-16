import unittest
from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, ARP
from packet_analyzer import packet_protocol, packet_row, analyze_packets, summarize_sessions


class PacketAnalyzerTests(unittest.TestCase):
    def test_tcp_protocol_and_ports(self):
        pkt = Ether()/IP(src="192.168.1.10", dst="192.168.1.20")/TCP(sport=51515, dport=443)
        row = packet_row(pkt, 1)
        self.assertEqual(row["protocol"], "TCP")
        self.assertEqual(row["source_port"], 51515)
        self.assertEqual(row["destination_port"], 443)

    def test_udp_protocol(self):
        pkt = Ether()/IP(src="10.0.0.1", dst="10.0.0.2")/UDP(sport=1000, dport=2000)
        self.assertEqual(packet_protocol(pkt), "UDP")

    def test_dns_protocol(self):
        pkt = Ether()/IP()/UDP(sport=53000, dport=53)/DNS(rd=1, qd=DNSQR(qname="example.test"))
        self.assertEqual(packet_protocol(pkt), "DNS")

    def test_arp_protocol(self):
        pkt = Ether()/ARP(psrc="192.168.1.2", pdst="192.168.1.1")
        self.assertEqual(packet_protocol(pkt), "ARP")

    def test_summary_counts_and_bytes(self):
        packets = [
            Ether()/IP(src="192.168.1.10", dst="192.168.1.20")/TCP(sport=5000, dport=80),
            Ether()/IP(src="192.168.1.20", dst="192.168.1.10")/TCP(sport=80, dport=5000),
            Ether()/IP(src="10.0.0.1", dst="10.0.0.2")/UDP(sport=1000, dport=2000),
        ]
        rows, summary = analyze_packets(packets)
        self.assertEqual(summary["packet_count"], 3)
        self.assertEqual(summary["protocol_counts"]["TCP"], 2)
        self.assertEqual(summary["protocol_counts"]["UDP"], 1)
        self.assertEqual(summary["total_bytes"], sum(len(p) for p in packets))

    def test_bidirectional_session_grouping(self):
        rows = [
            {"protocol":"TCP","source":"a","source_port":100,"destination":"b","destination_port":80,"length_bytes":60},
            {"protocol":"TCP","source":"b","source_port":80,"destination":"a","destination_port":100,"length_bytes":70},
        ]
        sessions = summarize_sessions(rows)
        self.assertEqual(len(sessions), 1)
        self.assertEqual(sessions[0]["packets"], 2)
        self.assertEqual(sessions[0]["total_bytes"], 130)


if __name__ == "__main__":
    unittest.main()
