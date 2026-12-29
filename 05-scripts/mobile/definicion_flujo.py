"""Identidad bidireccional de flujo IP usada en ataque y tráfico benigno.

La unidad de recuento es una conversación por PCAP. Para TCP, UDP y SCTP se
emplea el protocolo y el par no dirigido IP:puerto. ICMP usa identificador y
clase de mensaje; IGMP usa tipo. Los fragmentos sin cabecera de transporte
no crean un flujo adicional.
"""

CAMPOS = (
    'ip.src', 'ip.dst', 'ipv6.src', 'ipv6.dst',
    'tcp.srcport', 'tcp.dstport', 'udp.srcport', 'udp.dstport',
    'sctp.srcport', 'sctp.dstport', 'ip.proto', 'ipv6.nxt',
    'icmp.ident', 'icmp.type', 'icmp.code', 'icmpv6.type', 'icmpv6.code',
    'icmpv6.echo.identifier',
    'igmp.type',
)
VERSION = 'ip-bidireccional-v3'


def identidad(f):
    src = f.get('ip.src') or f.get('ipv6.src')
    dst = f.get('ip.dst') or f.get('ipv6.dst')
    if not src or not dst:
        return None
    for proto, s, d in (
        ('TCP', 'tcp.srcport', 'tcp.dstport'),
        ('UDP', 'udp.srcport', 'udp.dstport'),
        ('SCTP', 'sctp.srcport', 'sctp.dstport'),
    ):
        if f.get(s) and f.get(d):
            return (proto, *sorted(((src, f[s]), (dst, f[d]))))
    number = f.get('ip.proto') or f.get('ipv6.nxt') or 'IP'
    if number in ('6', '17', '132'):
        return None  # Fragmento no inicial sin puertos.
    ends = tuple(sorted(((src, ''), (dst, ''))))
    if f.get('icmp.type') or number == '1':
        kind = f.get('icmp.type', '')
        kind = 'echo' if kind in ('0', '8') else kind + ':' + f.get('icmp.code', '')
        return ('ICMP', kind, f.get('icmp.ident', ''), *ends)
    if f.get('icmpv6.type') or number == '58':
        kind = f.get('icmpv6.type', '')
        kind = 'echo' if kind in ('128', '129') else kind + ':' + f.get('icmpv6.code', '')
        return ('ICMPv6', kind, f.get('icmpv6.echo.identifier', ''), *ends)
    if f.get('igmp.type') or number == '2':
        return ('IGMP', f.get('igmp.type', ''), *ends)
    return ('IP:' + number, *ends)
