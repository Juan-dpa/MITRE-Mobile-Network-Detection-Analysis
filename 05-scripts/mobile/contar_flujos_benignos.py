"""Cuenta flujos benignos con la definición compartida del estudio.

Usa TShark para extraer IP, protocolo y puertos. Solo conserva en memoria los
flujos del PCAP actual y guarda un punto de control para poder reanudar.
"""

import argparse
import csv
import json
import subprocess
import sys
from pathlib import Path
from definicion_flujo import CAMPOS, VERSION, identidad


def contar(tshark, pcap):
    # La ruta de origen supera MAX_PATH en algunos PCAP de MingledApp.
    # TShark recibe los mismos bytes por stdin para evitar esa limitación.
    cmd = [str(tshark), "-n", "-r", "-", "-T", "fields", "-E", "separator=|", "-E", "occurrence=f"]
    for campo in CAMPOS:
        cmd.extend(["-e", campo])
    flujos = set()
    paquetes_ip = 0
    with Path(pcap).open('rb') as entrada, subprocess.Popen(
        cmd, stdin=entrada, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, encoding="utf-8", errors="replace") as proceso:
        for linea in proceso.stdout:
            partes = linea.rstrip("\r\n").split("|")
            if len(partes) != len(CAMPOS):
                continue
            f = dict(zip(CAMPOS, partes))
            src, dst = (f['ip.src'] or f['ipv6.src'], f['ip.dst'] or f['ipv6.dst'])
            if not (src and dst):
                continue
            paquetes_ip += 1
            key = identidad(f)
            if key is not None:
                flujos.add(key)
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
    parser.add_argument("--desglose", type=Path, help="CSV auditable con el recuento por PCAP")
    args = parser.parse_args()
    if not args.pcaps.is_dir():
        parser.error(f"No existe {args.pcaps}")
    archivos = sorted((p for p in args.pcaps.rglob("*") if p.is_file() and p.suffix.lower() in {".pcap", ".pcapng"}), key=str)
    if not archivos:
        parser.error("No hay PCAPs benignos")
    args.checkpoint.parent.mkdir(parents=True, exist_ok=True)
    estado = json.loads(args.checkpoint.read_text(encoding="utf-8")) if args.checkpoint.exists() else {'_metodo': VERSION}
    if estado.get('_metodo') != VERSION:
        raise RuntimeError('El checkpoint usa otra definición de flujo; elige una ruta nueva')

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
    if actual != estado.keys() - {'_metodo'}:
        raise RuntimeError("El checkpoint contiene otros PCAPs; revísalo antes de publicar el total")
    resultado = {
        "pcaps_benignos": len(archivos),
        "flujos_benignos": sum(v["flujos"] for k,v in estado.items() if k != '_metodo'),
        "paquetes_ip": sum(v["paquetes_ip"] for k,v in estado.items() if k != '_metodo'),
        "criterio": "Por PCAP y par IP:puerto bidireccional para TCP/UDP/SCTP; ICMP por clase e identificador; IGMP por tipo; otros por protocolo y extremos. Se suman los PCAP benignos.",
        "metodo": VERSION,
    }
    args.salida.parent.mkdir(parents=True, exist_ok=True)
    args.salida.write_text(json.dumps(resultado, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if args.desglose:
        args.desglose.parent.mkdir(parents=True, exist_ok=True)
        with args.desglose.open('w', encoding='utf-8', newline='') as archivo:
            writer = csv.writer(archivo)
            writer.writerow(('pcap', 'bytes', 'paquetes_ip', 'flujos'))
            for nombre in sorted(actual):
                fila = estado[nombre]
                writer.writerow((nombre, fila['bytes'], fila['paquetes_ip'], fila['flujos']))
    print(json.dumps(resultado, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
