"""Generate synthetic lab traffic. No real traffic is captured or transmitted."""
from pathlib import Path
from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, ICMP, wrpcap
packets, base = [], 1700000000.0
for i in range(8):
    p = Ether()/IP(src="192.0.2.10", dst="198.51.100.53")/UDP(sport=53000+i, dport=53)/DNS(rd=1, qd=DNSQR(qname="example.test"))
    p.time = base+i; packets.append(p)
for i in range(15):
    p = Ether()/IP(src="192.0.2.20", dst="198.51.100.80")/TCP(sport=40000, dport=80, flags="PA", seq=1000+i*10)/b"GET /lab HTTP/1.1\r\nHost: example.test\r\n\r\n"
    p.time = base+20+i; packets.append(p)
for i in range(110):
    p = Ether()/IP(src="192.0.2.99", dst="198.51.100.10")/ICMP()
    p.time = base+40+i; packets.append(p)
out = Path(__file__).parent/"samples"/"synthetic_lab.pcap"
out.parent.mkdir(exist_ok=True)
wrpcap(str(out), packets)
print(f"Created {out} with {len(packets)} synthetic packets.")
