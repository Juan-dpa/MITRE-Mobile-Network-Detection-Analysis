"""Conjuntos sintéticos para comprobar todos los dominios e IP de Echap."""

import json
import re
import struct
from pathlib import Path

from crear_pcaps_prueba_echap import OUT, dns_query, packet, tcp_frame


root = Path(__file__).resolve().parents[2]
source = (root / "rulesets/suricata/echap/suricata.rules").read_text(encoding="utf-8").splitlines()
dns = []
ips = []
for line in source:
    sid = int(re.search(r"sid:(\d+);", line).group(1))
    if line.startswith("alert dns"):
        dns.append((re.search(r'content:"([^";]+)"', line).group(1), sid))
    elif line.startswith("alert ip"):
        ips.append((re.search(r"-> \[([^\]]+)\]", line).group(1), sid))


def save(name, frames):
    with (OUT / f"{name}.pcap").open("wb") as file:
        file.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i, frame in enumerate(frames):
            file.write(struct.pack("<IIII", 1700000000 + i // 1000, i % 1000, len(frame), len(frame)))
            file.write(frame)


save("todos_positivos", [packet("udp", dns_query(domain), sport=40000 + i) for i, (domain, _) in enumerate(dns)] +
     [packet("udp", dns_query("example.net"), dst=ip, sport=50000 + i) for i, (ip, _) in enumerate(ips)])
domain_set = {domain.lower() for domain, _ in dns}
negative = [domain for domain, _ in dns if "x." + domain.lower() not in domain_set]
save("todos_subdominios_negativos", [packet("udp", dns_query("x." + domain), sport=40000 + i) for i, domain in enumerate(negative)])


def tcp_packets(domains):
    frames = []
    for i, domain in enumerate(domains):
        sport = 40000 + i
        query = dns_query(domain)
        frames.extend([
            tcp_frame(b"", sport=sport, flags=2),
            tcp_frame(b"", src="8.8.8.8", dst="10.1.2.3", sport=53, dport=sport, seq=200, ack=101, flags=18),
            tcp_frame(b"", sport=sport, seq=101, ack=201, flags=16),
            tcp_frame(struct.pack("!H", len(query)) + query, sport=sport, seq=101, ack=201, flags=24),
        ])
    return frames


save("todos_tcp_positivos", tcp_packets([domain for domain, _ in dns]))
save("todos_tcp_subdominios_negativos", tcp_packets(["x." + domain for domain in negative]))
(OUT / "esperados.json").write_text(json.dumps({"dns": len(dns), "ip": len(ips), "sids": [sid for _, sid in dns + ips],
                                         "subdominios_negativos": len(negative)}, indent=2), encoding="utf-8")
print("positivos", len(dns) + len(ips), "negativos", len(negative))
