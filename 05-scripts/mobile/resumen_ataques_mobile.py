"""Resume alertas de ataque por PCAP único y su técnica principal.

Las técnicas colaterales se documentan en el Excel, sin duplicar la captura
ni atribuirles automáticamente las alertas del PCAP.
"""

import argparse
import csv
import re
from collections import Counter
from pathlib import Path

from parametros_mobile import RAIZ, nombres_pcaps, validar_logs_completos


SID = re.compile(r"\[\*\*\]\s+\[\d+:(\d+):\d+\]")
PRIORIDAD = re.compile(r"\[Priority:\s*(\d+)\]", re.IGNORECASE)
FLUJO = re.compile(r"\{(.*?)\}\s+(\S+)\s+->\s+(\S+)")
CABECERA = [
    "motor", "ruleset", "prioridad_max", "fila_excel", "pcap", "tecnica",
    "tecnica_efectiva", "pcap_compartido", "alertas", "sids_unicos",
    "flujos_alertados", "alertas_distintas_por_flujo", "pcap_con_alerta",
]


def cargar_mapa(ruta, inventario):
    with Path(ruta).open(newline="", encoding="utf-8") as archivo:
        filas = list(csv.DictReader(archivo))
    pcaps_mapa = {fila["pcap"] for fila in filas}
    pcaps_inventario = {Path(nombre).stem for nombre in nombres_pcaps(inventario)["Ataques"]}
    if {Path(nombre).stem for nombre in pcaps_mapa} != pcaps_inventario:
        raise ValueError("El mapa PCAP-técnica no coincide con los ataques del inventario")
    if len({fila["fila_excel"] for fila in filas}) != len(filas):
        raise ValueError("Hay filas Excel duplicadas en el mapa")
    multiplicidad = Counter(fila["pcap"] for fila in filas)
    if any(n != 1 for n in multiplicidad.values()):
        raise ValueError("Hay PCAP duplicados en el mapa; las técnicas colaterales deben figurar en el Excel")
    return filas, multiplicidad


def contar_pcap(log):
    por_prioridad = {limite: {"alertas": 0, "sids": set(), "flujos": set(), "sid_flujo": set()} for limite in (4, 3, 2, 1)}
    with Path(log).open(encoding="utf-8", errors="replace") as archivo:
        for linea in archivo:
            sid = SID.search(linea)
            prioridad = PRIORIDAD.search(linea)
            if not sid or not prioridad:
                continue
            flujo = FLUJO.search(linea)
            if flujo:
                extremos = tuple(sorted((flujo.group(2), flujo.group(3))))
                clave = (flujo.group(1).strip(), *extremos)
            else:
                clave = (linea.strip(),)
            for limite, datos in por_prioridad.items():
                if int(prioridad.group(1)) <= limite:
                    datos["alertas"] += 1
                    datos["sids"].add(sid.group(1))
                    datos["flujos"].add(clave)
                    datos["sid_flujo"].add((clave, sid.group(1)))
    return por_prioridad


def resumir(logs, mapa, motor, salida, inventario):
    validar_logs_completos(logs, inventario)
    filas_mapa, multiplicidad = cargar_mapa(mapa, inventario)
    salida.parent.mkdir(parents=True, exist_ok=True)
    with salida.open("w", newline="", encoding="utf-8") as archivo:
        escritor = csv.DictWriter(archivo, fieldnames=CABECERA)
        escritor.writeheader()
        for numero in range(1, 10):
            rs = f"RS{numero}"
            por_pcap = {}
            for fila in filas_mapa:
                pcap = fila["pcap"]
                if pcap not in por_pcap:
                    por_pcap[pcap] = contar_pcap(logs / rs / "Ataques" / f"{Path(pcap).stem}.log")
                for limite, datos in por_pcap[pcap].items():
                    escritor.writerow({
                        "motor": motor,
                        "ruleset": rs,
                        "prioridad_max": limite,
                        "fila_excel": fila["fila_excel"],
                        "pcap": pcap,
                        "tecnica": fila["tecnica"],
                        "tecnica_efectiva": fila["tecnica_efectiva"],
                        "pcap_compartido": int(multiplicidad[pcap] > 1),
                        "alertas": datos["alertas"],
                        "sids_unicos": len(datos["sids"]),
                        "flujos_alertados": len(datos["flujos"]),
                        "alertas_distintas_por_flujo": len(datos["sid_flujo"]),
                        "pcap_con_alerta": int(datos["alertas"] > 0),
                    })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--motor", choices=["snort", "suricata"], required=True)
    parser.add_argument("--logs", type=Path)
    parser.add_argument("--mapa", type=Path, default=RAIZ / "02-analysis/metadata/inventario/mapa_ataques_tecnicas.csv")
    parser.add_argument("--inventario", type=Path, default=RAIZ / "02-analysis/metadata/inventario/pcaps.csv")
    parser.add_argument("--salida", type=Path)
    args = parser.parse_args()
    logs = args.logs or RAIZ / "02-analysis/runtime" / args.motor / "logs"
    salida = args.salida or RAIZ / "02-analysis/runtime" / args.motor / "intermedios/resumen_ataques_por_tecnica.csv"
    resumir(logs, args.mapa, args.motor, salida, args.inventario)
    print(f"Resumen observacional de ataques: {salida}")


if __name__ == "__main__":
    main()
