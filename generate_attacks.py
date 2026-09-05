from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, raw, wrpcap
import time

packets = []
target_ip = "192.168.1.100"
malicious_src = "10.0.0.50"
base_time = time.time()

dummy_mac = "00:11:22:33:44:55"

print("[*] Generating Port Scan...")
for i, port in enumerate(range(20, 55)):
    pkt = Ether(src=dummy_mac, dst=dummy_mac) / IP(src=malicious_src, dst=target_ip) / TCP(dport=port, flags="S")
    pkt.time = base_time + (i * 0.5)
    packets.append(pkt)

print("[*] Generating DGA DNS Queries...")
dga_domains = ["qkwz9x7zbvncqwerty.com", "zxvcmnbaskdjfhgqwei.net"]
for i, domain in enumerate(dga_domains):
    pkt = Ether(src=dummy_mac, dst=dummy_mac) / IP(src=malicious_src, dst="8.8.8.8") / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname=domain))
    pkt.time = base_time + (i * 2.0)
    packets.append(pkt)

print("[*] Generating C2 Beaconing (regular interval check-ins)...")
c2_src, c2_dst = "192.168.1.44", "45.33.12.9"
for i in range(30):
    pkt = Ether(src=dummy_mac, dst=dummy_mac) / IP(src=c2_src, dst=c2_dst) / TCP(sport=51000, dport=8080, flags="PA") / raw(b"beacon")
    pkt.time = base_time + (i * 2.0)  
    packets.append(pkt)

print("[*] Generating Data Exfiltration (large one-way transfer)...")
exfil_src, exfil_dst = "192.168.1.77", "203.0.113.90"
for i in range(60):
    outbound_payload = b"D" * 1400
    pkt = Ether(src=dummy_mac, dst=dummy_mac) / IP(src=exfil_src, dst=exfil_dst) / TCP(sport=59000, dport=443, flags="PA") / raw(outbound_payload)
    pkt.time = base_time + (i * 0.1)
    packets.append(pkt)

for i in range(3):
    pkt = Ether(src=dummy_mac, dst=dummy_mac) / IP(src=exfil_dst, dst=exfil_src) / TCP(sport=443, dport=59000, flags="A")
    pkt.time = base_time + (i * 2.0) + 0.05
    packets.append(pkt)

print("[*] Generating Background Throughput Noise (benign, balanced traffic)...")
noise_src, noise_dst = "192.168.1.25", "203.0.113.5"
for i in range(2500):
    outbound_payload = b"X" * 700
    out_pkt = Ether(src=dummy_mac, dst=dummy_mac) / IP(src=noise_src, dst=noise_dst) / TCP(sport=54321, dport=443, flags="PA") / raw(outbound_payload)
    out_pkt.time = base_time + (i * 0.02)
    packets.append(out_pkt)

    inbound_payload = b"Y" * 700
    in_pkt = Ether(src=dummy_mac, dst=dummy_mac) / IP(src=noise_dst, dst=noise_src) / TCP(sport=443, dport=54321, flags="PA") / raw(inbound_payload)
    in_pkt.time = base_time + (i * 0.02) + 0.005
    packets.append(in_pkt)

packets.sort(key=lambda p: p.time)

wrpcap("data/full_threat_suite.pcap", packets)
print(f"[+] Created data/full_threat_suite.pcap with {len(packets)} packets covering "
      f"port scan, DGA, C2 beaconing, exfiltration, and balanced background noise.")