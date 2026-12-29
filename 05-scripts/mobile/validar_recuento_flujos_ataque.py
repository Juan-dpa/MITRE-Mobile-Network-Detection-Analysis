#!/usr/bin/env python3
"""Verifica los flujos de ataque anotados frente a los PCAP finales.

La atribución principal/colateral es manual: el script comprueba que los IDs
existen, que los hashes son los previstos y que el total cuenta la unión.
No deriva la técnica a partir de puertos o alertas IDS.
"""
import argparse
import csv
import hashlib
from pathlib import Path
import subprocess


def sha256(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda:f.read(1024*1024),b''):h.update(block)
    return h.hexdigest()


def flow_ids(path,tshark):
    result=subprocess.run([tshark,'-r',str(path),'-T','fields',
        '-e','tcp.stream','-e','sctp.srcport','-e','sctp.dstport'],
        capture_output=True,text=True,check=True)
    actual=set()
    for line in result.stdout.splitlines():
        parts=line.split('\t')
        if parts[0]:actual.update('tcp:'+x for x in parts[0].split(',') if x)
        if len(parts)>=3 and parts[1] and parts[2]:
            a,b=sorted((int(parts[1]),int(parts[2])))
            actual.add(f'sctp:{a}-{b}')
    return actual


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo',type=Path,default=Path(__file__).resolve().parents[2])
    parser.add_argument('--tshark',default='tshark')
    args=parser.parse_args()
    repo=args.repo.resolve()
    table=repo/'02-analysis/metadata/inventario/recuentos_flujos_ataque.csv'
    rows=list(csv.DictReader(table.open(encoding='utf-8-sig',newline='')))
    assert len(rows)==33 and len({r['pcap'] for r in rows})==33
    assert {int(r['fila_excel']) for r in rows}==set(range(3,36))
    for row in rows:
        pcap=repo/'01-traffic/attacks/pcaps/new'/row['pcap']
        assert sha256(pcap)==row['sha256'],row['pcap']
        actual=flow_ids(pcap,args.tshark)
        principal=set(filter(None,row['ids_principales'].split('|')))
        colateral=set(filter(None,row['ids_colaterales'].split('|')))
        assert principal|colateral<=actual,row['pcap']
        assert len(principal)==int(row['flujos_principales']),row['pcap']
        assert len(colateral)==int(row['flujos_colaterales']),row['pcap']
        assert len(principal|colateral)==int(row['flujos_ataque_total']),row['pcap']
    print(f'OK: {len(rows)} PCAP; hashes y flujos verificados')


if __name__=='__main__':main()
