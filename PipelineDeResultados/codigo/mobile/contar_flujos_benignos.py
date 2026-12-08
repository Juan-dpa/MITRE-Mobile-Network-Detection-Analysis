"""Cuenta flujos benignos: tupla no dirigida por PCAP.

Usa TShark para extraer IP, protocolo y puertos. Solo conserva en memoria los
flujos del PCAP actual y guarda un punto de control para poder reanudar.
"""

import argparse
import csv
import json
import subprocess
import sys
from pathlib import Path


CAMPOS = [
    "ip.src", "ip.dst", "ipv6.src", "ipv6.dst", "tcp.srcport", "tcp.dstport",
    "udp.srcport", "udp.dstport", "ip.proto", "ipv6.nxt",
]


def contar(tshark, pcap):
    cmd = [str(tshark), "-n", "-r", str(pcap), "-T", "fields", "-E", "separator=|", "-E", "occurrence=f"]
    for campo in CAMPOS:
        cmd.extend(["-e", campo])
    flujos = set()
    paquetes_ip = 0
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace") as proceso:
        for linea in proceso.stdout:
            partes = linea.rstrip("\r\n").split("|")
            if len(partes) != len(CAMPOS):
                continue
            ip_src, ip_dst, ip6_src, ip6_dst, tcp_src, tcp_dst, udp_src, udp_dst, ip_proto, ip6_proto = partes
            src, dst = (ip_src, ip_dst) if ip_src and ip_dst else (ip6_src, ip6_dst)
            if not (src and dst):
                continue
            paquetes_ip += 1
            if tcp_src and tcp_dst:
                protocolo, puerto_src, puerto_dst = "TCP", tcp_src, tcp_dst
            elif udp_src and udp_dst:
                protocolo, puerto_src, puerto_dst = "UDP", udp_src, udp_dst
            else:
                protocolo = ip_proto or ip6_proto or "IP"
                if protocolo in {"6", "17"}:  # Fragmento sin puertos: no crear otro flujo ficticio.
                    continue
                puerto_src = puerto_dst = ""
            extremos = tuple(sorted(((src, puerto_src), (dst, puerto_dst))))
            flujos.add((protocolo, *extremos))
        error = proceso.stderr.read()
        codigo = proceso.wait()
    if codigo:
        raise RuntimeError(f"TShark falló con {pcap}: {error.strip()}")
    return len(flujos), paquetes_ip


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pcaps", type=Path, required=True, help="Raíz de los PCAPs benignos")
    parser.add_argument("--tshark", type=Path, default=Path("tshark"))
    parser.add_argument("--checkpoint", type=Path, required=True)
    parser.add_argument("--salida", type=Path, required=True)
    args = parser.parse_args()
    if not args.pcaps.is_dir():
        parser.error(f"No existe {args.pcaps}")
    archivos = sorted((p for p in args.pcaps.rglob("*") if p.is_file() and p.suffix.lower() in {".pcap", ".pcapng"}), key=str)
    if not archivos:
        parser.error("No hay PCAPs benignos")
    args.checkpoint.parent.mkdir(parents=True, exist_ok=True)
    estado = json.loads(args.checkpoint.read_text(encoding="utf-8")) if args.checkpoint.exists() else {}

    for indice, pcap in enumerate(archivos, 1):
        relativo = pcap.relative_to(args.pcaps).as_posix()
        stat = pcap.stat()
        guardado = estado.get(relativo)
        if guardado and guardado["bytes"] == stat.st_size and guardado["mtime_ns"] == stat.st_mtime_ns:
            continue
        n, paquetes = contar(args.tshark, pcap)
        estado[relativo] = {"bytes": stat.st_size, "mtime_ns": stat.st_mtime_ns, "flujos": n, "paquetes_ip": paquetes}
        temporal = args.checkpoint.with_suffix(".tmp")
        temporal.write_text(json.dumps(estado, ensure_ascii=False, indent=2), encoding="utf-8")
        temporal.replace(args.checkpoint)
        print(f"[{indice}/{len(archivos)}] {relativo}: {n} flujos", flush=True)

    actual = {p.relative_to(args.pcaps).as_posix() for p in archivos}
    if actual != estado.keys():
        raise RuntimeError("El checkpoint contiene otros PCAPs; revísalo antes de publicar el total")
    resultado = {
        "pcaps_benignos": len(archivos),
        "flujos_benignos": sum(v["flujos"] for v in estado.values()),
        "paquetes_ip": sum(v["paquetes_ip"] for v in estado.values()),
        "criterio": "Por PCAP, protocolo y par no dirigido de IP:puerto; se suman los flujos de todos los PCAPs benignos.",
    }
    args.salida.parent.mkdir(parents=True, exist_ok=True)
    args.salida.write_text(json.dumps(resultado, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(resultado, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
