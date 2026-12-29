#!/usr/bin/env python3
"""Construye CSV de flujos desde los PCAP y el marcado revisado del inventario.

La atribución P/C y los recuentos de mensajes/instancias son datos manuales
conservados en metadata/inventario; tshark solo extrae identidad y tiempos.
"""

import argparse
import csv
import hashlib
import re
import subprocess
from collections import defaultdict
from pathlib import Path
from definicion_flujo import CAMPOS, VERSION, identidad

HEAD = ['Flow Number', 'Seq', 'Start TimeStamp', 'Finish TimeStamp', 'Protocol',
        'Src IP', 'Src Port', 'Dst IP', 'Dst Port', 'ICMP ID', 'Type',
        'ID Sub/Technique', '#Attack Messages', '#Attack Instances',
        'Collateral technique IDs']
FIELDS = list(dict.fromkeys(['frame.number', 'frame.time_epoch', 'ip.src', 'ip.dst',
          'ipv6.src', 'ipv6.dst', 'tcp.stream', 'tcp.srcport', 'tcp.dstport',
          'udp.srcport', 'udp.dstport', 'sctp.srcport', 'sctp.dstport',
          'icmp.ident', 'icmpv6.type', 'icmp.type', 'tcp.len', '_ws.col.Protocol',
          *CAMPOS]))

# Reparto manual de instancias entre conversaciones. La suma debe coincidir con
# recuentos_ataques_pcap.csv.
P_INST = {
    'T1481.002-Web_Service-HTTP.pcapng': {'tcp:4': 1},
    'T1604-Proxy_Through_Victim-SOCKS41.pcapng': {'tcp:1': 1},
    'T1407-Download_New_Code_at_Runtime-HTTP1.pcapng': {'tcp:2': 1},
    'T1407-Download_New_Code_at_Runtime-HTTP2.pcapng': {'tcp:1': 1, 'tcp:2': 1},
    'T1604-Proxy_Through_Victim-TCP.pcapng': {'tcp:1': 1},
    'T1428-Exploitation_of_Remote_Services-FTP1.pcapng': {'tcp:0': 1},
    'T1481.003-Web_Service-TLS1.pcapng': {'tcp:6': 1},
    'T1638-Adversary_in_the_Middle-TLS.pcapng': {'tcp:1': 1, 'tcp:2': 1},
    'T1407-Download_New_Code_at_Runtime-HTTP3.pcapng': {'tcp:1': 1, 'tcp:2': 1, 'tcp:3': 1},
    'T1407-Download_New_Code_at_Runtime-FTP.pcapng': {'tcp:0': 1},
    'T1481.003-Web_Service-TLS2.pcapng': {'tcp:4': 1},
    'T1604-Proxy_Through_Victim-SOCKS42.pcapng': {'tcp:4': 1},
    'T1407-Download_New_Code_at_Runtime-HTTP5.pcapng': {f'tcp:{i}': 1 for i in range(16)},
    'T1509-Non_Standard_Port-WSS.pcapng': {f'tcp:{i}': 1 for i in range(11)},
    'T1430.002-Location_Tracking-MAP2.pcapng': {'sctp:8049-8050': 1, 'sctp:8053-8054': 1},
    'T1430.002-Location_Tracking-MAP3.pcapng': {'sctp:8019-8020': 2, 'sctp:8049-8050': 1},
}
C_INST = {
    'T1604-Proxy_Through_Victim-SOCKS41.pcapng': {'tcp:1': 1},
    'T1604-Proxy_Through_Victim-SOCKS42.pcapng': {'tcp:4': 1},
    'T1407-Download_New_Code_at_Runtime-HTTP2.pcapng': {f'tcp:{i}': 1 for i in range(3)},
    'T1407-Download_New_Code_at_Runtime-HTTP3.pcapng': {f'tcp:{i}': 1 for i in range(5)},
    'T1407-Download_New_Code_at_Runtime-HTTP5.pcapng': {f'tcp:{i}': 1 for i in range(17)},
    'T1430.002-Location_Tracking-MAP3.pcapng': {'sctp:8049-8050': 1},
}
MSG_BY_FLOW = {
    'T1481.002-Web_Service-HTTP.pcapng': {f'tcp:{i}': n for i, n in enumerate((3, 133, 3, 27, 3))},
    'T1407-Download_New_Code_at_Runtime-HTTP5.pcapng': {**{f'tcp:{i}': 7 for i in range(16)}, 'tcp:16': 2},
    'T1509-Non_Standard_Port-WSS.pcapng': {f'tcp:{i}': n for i, n in enumerate((2, 2, 24, 2, 2, 2, 2, 2, 2, 275, 123))},
}


def sha256(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def read_packets(path, tshark):
    cmd = [tshark, '-n', '-r', str(path), '-T', 'fields']
    for field in FIELDS:
        cmd += ['-e', field]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=True,
                          encoding='utf-8', errors='replace')
    packets = []
    for line in proc.stdout.splitlines():
        cells = (line.split('\t') + [''] * len(FIELDS))[:len(FIELDS)]
        p = dict(zip(FIELDS, cells))
        p['src'] = p['ip.src'] or p['ipv6.src']
        p['dst'] = p['ip.dst'] or p['ipv6.dst']
        p['canonical'] = identidad(p)
        if p['canonical'] is None:
            continue
        if p['tcp.stream']:
            p['id'] = 'tcp:' + p['tcp.stream'].split(',')[0]
            p['proto'] = 'TCP'
            p['sport'], p['dport'] = p['tcp.srcport'], p['tcp.dstport']
        elif p['sctp.srcport'] and p['sctp.dstport']:
            a, b = sorted((int(p['sctp.srcport']), int(p['sctp.dstport'])))
            p['id'] = f'sctp:{a}-{b}'
            p['proto'] = 'SCTP'
            p['sport'], p['dport'] = p['sctp.srcport'], p['sctp.dstport']
        elif p['udp.srcport'] and p['udp.dstport']:
            pair = sorted(((p['src'], p['udp.srcport']), (p['dst'], p['udp.dstport'])))
            p['id'] = 'udp:' + '|'.join(f'{ip}:{port}' for ip, port in pair)
            p['proto'] = 'UDP'
            p['sport'], p['dport'] = p['udp.srcport'], p['udp.dstport']
        else:
            p['id'] = repr(p['canonical'])
            p['proto'] = p['canonical'][0]
            p['sport'] = p['dport'] = ''
        packets.append(p)
    return packets


def message_counts(packets, evidence, expected, manual_breakdown):
    if manual_breakdown is not None:
        assert sum(manual_breakdown.values()) == expected
        return manual_breakdown
    numbers = set()
    for token in evidence.split('+'):
        if re.fullmatch(r'\d+', token):
            numbers.add(int(token))
        elif re.fullmatch(r'\d+-\d+', token):
            a, b = map(int, token.split('-'))
            numbers.update(range(a, b + 1))
        else:
            raise ValueError(f'No se entiende la referencia de tramas: {evidence}')
    selected = [p for p in packets if int(p['frame.number']) in numbers]
    # En intervalos amplios se excluyen ACK puros y señalización SCTP.
    if len(selected) != expected:
        selected = [p for p in selected if int(p['tcp.len'] or 0) > 0 or
                    p['_ws.col.Protocol'] in ('GSM MAP', 'GSM SMS')]
    assert len(selected) == expected, (evidence, len(selected), expected)
    out = defaultdict(int)
    for p in selected:
        out[p['id']] += 1
    return dict(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--repo', type=Path, default=Path(__file__).resolve().parents[2])
    ap.add_argument('--tshark', default='tshark')
    ap.add_argument('--output', type=Path)
    args = ap.parse_args()
    repo = args.repo
    meta = repo / '02-analysis/metadata/inventario'
    flows = list(csv.DictReader((meta / 'recuentos_flujos_ataque.csv').open(encoding='utf-8-sig', newline='')))
    names = {r['nombre_final']: r for r in csv.DictReader((repo / '01-traffic/attacks/mapa_nombres_pcapng.csv').open(encoding='utf-8-sig', newline=''))}
    counts = {r['pcap']: r for r in csv.DictReader((meta / 'recuentos_ataques_pcap.csv').open(encoding='utf-8-sig', newline=''))}
    output = args.output or repo / '01-traffic/attacks/flows'
    output.mkdir(parents=True, exist_ok=True)
    summary = []
    for entry in flows:
        name = entry['pcap']
        pcap = repo / '01-traffic/attacks/pcaps/new' / name
        assert sha256(pcap) == entry['sha256'], name
        original = names[name]['nombre_anterior']
        manual = counts[original]
        principal = set(filter(None, entry['ids_principales'].split('|')))
        collateral = set(filter(None, entry['ids_colaterales'].split('|')))
        tech = entry['pcap'].split('-', 1)[0]
        # SS7 intercept:sms es una secuencia colateral, sin ID ATT&CK propio
        # declarado en el estudio; no se le inventa uno.
        colltech = ('intercept:sms (sin ID ATT&CK)' if tech == 'T1430.002'
                    else 'T1509') if collateral else ''
        packets = read_packets(pcap, args.tshark)
        groups = defaultdict(list)
        canonical_to_id = {}
        for p in packets:
            before = canonical_to_id.setdefault(p['canonical'], p['id'])
            assert before == p['id'], (name, p['canonical'], before, p['id'])
            groups[p['id']].append(p)
        assert len(canonical_to_id) == len(groups), name
        assert principal | collateral <= groups.keys(), name
        msg = message_counts(packets, manual['tramas'], int(manual['mensajes']), MSG_BY_FLOW.get(name))
        assert set(msg) <= principal | collateral, (name, msg.keys() - (principal | collateral))
        pi = P_INST.get(name)
        if pi is None:
            assert len(principal) == 1, name
            pi = {next(iter(principal)): int(manual['principales'])}
        expected_c = int(manual['colaterales'])
        ci = C_INST.get(name)
        if ci is None:
            assert len(collateral) <= 1, name
            ci = {next(iter(collateral)): expected_c} if collateral else {}
        assert set(pi) <= principal and set(ci) <= collateral, name
        assert sum(pi.values()) == int(manual['principales']), name
        assert sum(ci.values()) == expected_c, name
        assert sum(msg.values()) == int(manual['mensajes']), name
        rows = []
        for number, (flowid, members) in enumerate(sorted(groups.items(), key=lambda kv: int(kv[1][0]['frame.number'])), 1):
            directions = defaultdict(list)
            for p in members:
                directions[(p['src'], p['sport'], p['dst'], p['dport'])].append(p)
            typ = 'P' if flowid in principal else 'C' if flowid in collateral else 'L'
            for i, (_, direction) in enumerate(sorted(directions.items(), key=lambda kv: int(kv[1][0]['frame.number']))):
                first = direction[0]
                rows.append([number if i == 0 else '', len(rows)+1,
                    first['frame.time_epoch'], direction[-1]['frame.time_epoch'],
                    first['proto'], first['src'], first['sport'], first['dst'],
                    first['dport'], first['icmp.ident'] or first['icmpv6.echo.identifier'], typ if i == 0 else '',
                    tech if i == 0 and typ == 'P' else colltech if i == 0 and typ == 'C' else '',
                    msg.get(flowid, 0) if i == 0 and typ != 'L' else '',
                    pi.get(flowid, 0) + ci.get(flowid, 0) if i == 0 and typ != 'L' else '',
                    colltech if i == 0 and typ == 'P' and flowid in collateral else ''])
        with (output / (pcap.stem + '.csv')).open('w', encoding='utf-8', newline='') as f:
            wr = csv.writer(f)
            wr.writerow(HEAD)
            wr.writerows(rows)
        summary.append((name, len(groups), len(principal), len(collateral), len(rows), int(manual['mensajes']), int(manual['total'])))
    for s in summary:
        print(*s, sep='\t')


if __name__ == '__main__':
    main()
