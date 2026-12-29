"""Produce los CSV intermedios de los nueve RS de un motor Mobile.

Lee exclusivamente los logs normalizados. Exige la matriz completa antes de
escribir resultados, incluidos los PCAPs que no produjeron ninguna alerta.
"""

import argparse
import csv
import re
from collections import Counter
from pathlib import Path

from parametros_mobile import RAIZ, validar_logs_completos


SID = re.compile(r"\[\*\*\]\s+\[(\d+:\d+):\d+\]")


def escribir_csv(ruta, cabecera, filas):
    ruta.parent.mkdir(parents=True, exist_ok=True)
    with ruta.open("w", newline="", encoding="utf-8") as archivo:
        escritor = csv.writer(archivo)
        escritor.writerow(cabecera)
        escritor.writerows(filas)


def contar(logs):
    """Devuelve un contador por PCAP y otro global; un log vacío cuenta como cero."""
    por_pcap = []
    global_sids = Counter()
    for log in sorted(logs):
        sids = Counter()
        with log.open(encoding="utf-8", errors="replace") as archivo:
            for linea in archivo:
                coincidencia = SID.search(linea)
                if coincidencia:
                    sids[coincidencia.group(1)] += 1
        por_pcap.append((log.stem, sum(sids.values())))
        global_sids.update(sids)
    return por_pcap, global_sids


def procesar(logs, salida, inventario):
    validar_logs_completos(logs, inventario)
    for numero in range(1, 10):
        rs = f"RS{numero}"
        for tipo, etiqueta in (("Ataques", "Ataques"), ("Legitimo", "Legitimo")):
            por_pcap, sids = contar((logs / rs / tipo).glob("*.log"))
            destino = salida / rs / tipo
            escribir_csv(destino / f"CSV_{rs}.csv", ["Nombre_PCAP", "Alertas_Totales"], por_pcap)
            orden = sorted(sids.items(), key=lambda item: (-item[1], *map(int, item[0].split(":"))))
            escribir_csv(
                destino / f"SIDs_{etiqueta}_{rs}.csv",
                ["GID:SID", "Apariciones_Totales"],
                orden,
            )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--motor", choices=["snort", "suricata"], required=True)
    parser.add_argument("--logs", type=Path)
    parser.add_argument("--salida", type=Path)
    parser.add_argument("--inventario", type=Path, default=RAIZ / "02-analysis/metadata/inventario/pcaps.csv")
    args = parser.parse_args()
    logs = args.logs or RAIZ / "02-analysis/runtime" / args.motor / "logs"
    salida = args.salida or RAIZ / "02-analysis/runtime" / args.motor / "intermedios"
    procesar(logs, salida, args.inventario)
    print(f"CSV intermedios completos: {salida}")


if __name__ == "__main__":
    main()
