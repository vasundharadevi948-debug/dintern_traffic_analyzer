"""Offline PCAP analysis helpers for defensive lab use."""
from collections import Counter
from io import BytesIO, StringIO
import csv, json
from scapy.all import IP, IPv6, TCP, UDP, ICMP, DNS, ARP, Ether, rdpcap


def read_pcap_bytes(pcap_bytes: bytes):
    """Read uploaded capture bytes without writing the capture to disk."""
    if not isinstance(pcap_bytes, (bytes, bytearray)) or not pcap_bytes:
        raise ValueError("The uploaded PCAP file is empty.")
    try:
        packets = rdpcap(BytesIO(pcap_bytes))
    except Exception as exc:
        raise ValueError("Could not read this file as a supported PCAP/PCAPNG capture.") from exc
    if not packets:
        raise ValueError("The capture contains no packets.")
    return packets


def _protocol_name(packet):
    if packet.haslayer(ARP): return "ARP"
    if packet.haslayer(DNS): return "DNS"
    if packet.haslayer(TCP): return "TCP"
    if packet.haslayer(UDP): return "UDP"
    if packet.haslayer(ICMP): return "ICMP"
    if packet.haslayer(IP): return "IPv4 (other)"
    if packet.haslayer(IPv6): return "IPv6 (other)"
    if packet.haslayer(Ether): return "Ethernet (other)"
    return "Other"


def analyze_packets(packets, volume_threshold=100):
    """Flag a source IP only when its count is greater than the threshold."""
    if volume_threshold < 1:
        raise ValueError("Volume threshold must be at least 1.")
    protocols, sources, destinations, pairs = Counter(), Counter(), Counter(), Counter()
    total_bytes = 0
    for packet in packets:
        protocols[_protocol_name(packet)] += 1
        total_bytes += len(packet)
        if packet.haslayer(IP):
            src, dst = packet[IP].src, packet[IP].dst
        elif packet.haslayer(IPv6):
            src, dst = packet[IPv6].src, packet[IPv6].dst
        else:
            src = dst = None
        if src: sources[src] += 1
        if dst: destinations[dst] += 1
        if src and dst: pairs[(src, dst)] += 1
    flagged = [{"source": ip, "packet_count": count, "threshold": volume_threshold}
               for ip, count in sources.most_common() if count > volume_threshold]
    return {
        "total_packets": len(packets), "total_bytes": total_bytes,
        "protocol_counts": dict(protocols.most_common()),
        "source_counts": dict(sources.most_common()),
        "destination_counts": dict(destinations.most_common()),
        "source_destination_pairs": [
            {"source": s, "destination": d, "packet_count": n}
            for (s, d), n in pairs.most_common()],
        "volume_threshold": volume_threshold, "flagged_sources": flagged,
    }


def report_json(summary):
    return json.dumps(summary, indent=2)


def report_csv(summary):
    stream = StringIO()
    writer = csv.writer(stream)
    writer.writerow(["section", "address_or_protocol", "packet_count"])
    for name, count in summary["protocol_counts"].items(): writer.writerow(["protocol", name, count])
    for name, count in summary["source_counts"].items(): writer.writerow(["source", name, count])
    for name, count in summary["destination_counts"].items(): writer.writerow(["destination", name, count])
    for item in summary["flagged_sources"]: writer.writerow(["flagged_source", item["source"], item["packet_count"]])
    return stream.getvalue()
