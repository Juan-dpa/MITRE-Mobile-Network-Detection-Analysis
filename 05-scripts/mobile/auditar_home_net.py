"""Comprueba la cobertura de HOME_NET en todas las capturas benignas."""

import argparse
import csv
import ipaddress
import json
import subprocess
from collections import Counter
from functools import lru_cache
from pathlib import Path

from redes_mobile import HOME_NET


def redes():
    return tuple(ipaddress.ip_network(x) for x in HOME_NET.strip("[]").split(","))


def auditar(tshark, pcap, conjuntos):
    @lru_cache(maxsize=100000)
    def en_casa(texto):
        ip = ipaddress.ip_address(texto)
        return any(ip in r for r in conjuntos)

    cmd = [str(tshark), "-n", "-r", str(pcap), "-T", "fields", "-E", "separator=|",
           "-E", "occurrence=f", "-e", "ip.src", "-e", "ip.dst", "-e", "ipv6.src", "-e", "ipv6.dst"]
    clases = Counter()
    externos = Counter()
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, encoding="utf-8", errors="replace") as proceso:
        for linea in proceso.stdout:
            campos = linea.rstrip("\r\n").split("|")
            if len(campos) != 4:
                continue
            src, dst = (campos[0], campos[1]) if campos[0] and campos[1] else (campos[2], campos[3])
            if not (src and dst):
                continue
            try:
                src_home, dst_home = en_casa(src), en_casa(dst)
            except ValueError:
                continue
            clases["IP_en_total"] += 1
            clases["origen_HOME_NET" if src_home else "origen_fuera_HOME_NET"] += 1
            clases["destino_HOME_NET" if dst_home else "destino_fuera_HOME_NET"] += 1
            if not (src_home or dst_home):
                clases["ambos_fuera_HOME_NET"] += 1
            if not src_home:
                externos[src] += 1
        error = proceso.stderr.read()
        if proceso.wait():
            raise RuntimeError(f"TShark falló en {pcap}: {error.strip()}")
    return {"clases": dict(clases), "origenes_externos": dict(externos.most_common(20))}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--inventario", type=Path, required=True)
    p.add_argument("--pcaps", type=Path, required=True)
    p.add_argument("--checkpoint", type=Path, required=True)
    p.add_argument("--salida", type=Path, required=True)
    p.add_argument("--tshark", default="tshark")
    a = p.parse_args()
    with a.inventario.open(encoding="utf-8-sig", newline="") as f:
        entradas = [x for x in csv.DictReader(f) if x["tipo"] == "benigno"]
    estado = json.loads(a.checkpoint.read_text(encoding="utf-8")) if a.checkpoint.exists() else {}
    conjuntos = redes()
    for numero, entrada in enumerate(entradas, 1):
        clave = entrada["ruta_relativa"]
        archivo = a.pcaps / clave
        stat = archivo.stat()
        anterior = estado.get(clave)
        if anterior and anterior["bytes"] == stat.st_size and anterior["mtime_ns"] == stat.st_mtime_ns:
            continue
        resultado = auditar(a.tshark, archivo, conjuntos)
        estado[clave] = {"bytes": stat.st_size, "mtime_ns": stat.st_mtime_ns, **resultado}
        a.checkpoint.parent.mkdir(parents=True, exist_ok=True)
        temporal = a.checkpoint.with_suffix(".tmp")
        temporal.write_text(json.dumps(estado, ensure_ascii=False), encoding="utf-8")
        temporal.replace(a.checkpoint)
        if numero % 25 == 0 or numero == len(entradas):
            print(f"[{numero}/{len(entradas)}] capturas auditadas", flush=True)
    if set(estado) != {x["ruta_relativa"] for x in entradas}:
        raise RuntimeError("Checkpoint e inventario no coinciden")
    totales = Counter()
    pcaps_con_origen_fuera = 0
    ejemplos = []
    for clave, resultado in estado.items():
        totales.update(resultado["clases"])
        if resultado["clases"].get("origen_fuera_HOME_NET", 0):
            pcaps_con_origen_fuera += 1
            if len(ejemplos) < 20:
                ejemplos.append({"pcap": clave, "ips": resultado["origenes_externos"]})
    informe = {"home_net": HOME_NET, "pcaps_benignos": len(entradas),
               "pcaps_con_origen_fuera": pcaps_con_origen_fuera,
               "paquetes": dict(totales), "ejemplos": ejemplos,
               "criterio": "Una IP origen o destino se compara con los prefijos HOME_NET, paquete a paquete."}
    a.salida.parent.mkdir(parents=True, exist_ok=True)
    a.salida.write_text(json.dumps(informe, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in informe.items() if k != "ejemplos"}, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
