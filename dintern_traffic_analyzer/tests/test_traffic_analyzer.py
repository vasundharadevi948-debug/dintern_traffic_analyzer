import unittest
from scapy.all import Ether, IP, TCP, UDP, ICMP
from traffic_analyzer import analyze_packets, report_json, report_csv

class TrafficAnalyzerTests(unittest.TestCase):
    def setUp(self):
        self.packets = [Ether()/IP(src="192.0.2.1", dst="198.51.100.1")/TCP(), Ether()/IP(src="192.0.2.1", dst="198.51.100.2")/UDP(), Ether()/IP(src="192.0.2.2", dst="198.51.100.1")/ICMP()]
    def test_packet_total(self):
        self.assertEqual(analyze_packets(self.packets, 2)["total_packets"], 3)
    def test_protocol_summary(self):
        r = analyze_packets(self.packets, 2)["protocol_counts"]
        self.assertEqual((r["TCP"], r["UDP"], r["ICMP"]), (1, 1, 1))
    def test_endpoint_counts(self):
        r = analyze_packets(self.packets, 2)
        self.assertEqual(r["source_counts"]["192.0.2.1"], 2)
        self.assertEqual(r["destination_counts"]["198.51.100.1"], 2)
    def test_threshold_flags_only_above_limit(self):
        r = analyze_packets(self.packets, 1)
        self.assertEqual([x["source"] for x in r["flagged_sources"]], ["192.0.2.1"])
    def test_threshold_must_be_positive(self):
        with self.assertRaises(ValueError): analyze_packets(self.packets, 0)
    def test_report_exports(self):
        r = analyze_packets(self.packets, 10)
        self.assertIn('"total_packets": 3', report_json(r))
        self.assertIn("protocol,TCP,1", report_csv(r))

if __name__ == "__main__": unittest.main()
