"""PCAPs sintéticos mínimos para comparar reglas Echap nativas y traducidas."""

import ipaddress
import struct
from pathlib import Path


OUT = Path(__file__).resolve().parents[2] / "validacion/echap_pcaps"
OUT.mkdir(parents=True, exist_ok=True)


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    words = struct.unpack("!" + "H" * (len(data) // 2), data)
    total = sum(words)
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


def dns_query(domain):
    name = b"".join(bytes([len(label)]) + label.encode("ascii") for label in domain.split(".")) + b"\0"
    return struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + name + struct.pack("!HH", 1, 1)


def packet(proto, payload, dst="8.8.8.8", sport=40000):
    src_ip = ipaddress.IPv4Address("10.1.2.3").packed
    dst_ip = ipaddress.IPv4Address(dst).packed
    if proto == "udp":
        transport = struct.pack("!HHHH", sport, 53, 8 + len(payload), 0) + payload
        number = 17
    else:
        transport = struct.pack("!HHIIHHHH", sport, 53, 1, 1, 0x5018, 8192, 0, 0) + payload
        number = 6
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(transport), 1, 0, 64, number, 0, src_ip, dst_ip)
    head = head[:10] + struct.pack("!H", checksum(head)) + head[12:]
    return bytes.fromhex("00112233445566778899aabb0800") + head + transport


def tcp_frame(payload, src="10.1.2.3", dst="8.8.8.8", sport=40000, dport=53, seq=100, ack=0, flags=2):
    src_ip, dst_ip = ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed
    transport = struct.pack("!HHIIHHHH", sport, dport, seq, ack, (5 << 12) | flags, 8192, 0, 0) + payload
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, 6, len(transport))
    transport = transport[:16] + struct.pack("!H", checksum(pseudo + transport)) + transport[18:]
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(transport), 1, 0, 64, 6, 0, src_ip, dst_ip)
    head = head[:10] + struct.pack("!H", checksum(head)) + head[12:]
    return bytes.fromhex("00112233445566778899aabb0800") + head + transport


def tcp_dns_exchange(domain):
    query = dns_query(domain)
    return [
        tcp_frame(b"", flags=2),
        tcp_frame(b"", src="8.8.8.8", dst="10.1.2.3", sport=53, dport=40000, seq=200, ack=101, flags=18),
        tcp_frame(b"", seq=101, ack=201, flags=16),
        tcp_frame(struct.pack("!H", len(query)) + query, seq=101, ack=201, flags=24),
    ]


cases = {
    "dns_exacto_udp": packet("udp", dns_query("copy9.com")),
    "dns_mayusculas_udp": packet("udp", dns_query("COPY9.COM")),
    "dns_subdominio_udp": packet("udp", dns_query("x.copy9.com")),
    "dns_sufijo_extra_udp": packet("udp", dns_query("copy9.com.evil")),
    "dns_benigno_udp": packet("udp", dns_query("example.net")),
    "dns_exacto_tcp": tcp_dns_exchange("copy9.com"),
    "dns_subdominio_tcp": tcp_dns_exchange("x.copy9.com"),
    "ip_exacto_udp": packet("udp", dns_query("example.net"), "69.64.74.239"),
    "ip_benigno_udp": packet("udp", dns_query("example.net"), "69.64.74.240"),
}
for name, frames in cases.items():
    with (OUT / f"{name}.pcap").open("wb") as f:
        f.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for frame in frames if isinstance(frames, list) else [frames]:
            f.write(struct.pack("<IIII", 1700000000, 0, len(frame), len(frame)))
            f.write(frame)
print(f"{len(cases)} PCAPs en {OUT}")
