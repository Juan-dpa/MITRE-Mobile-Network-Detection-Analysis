"""Resume GID de alertas para interpretar diferencias entre motores, sin cambiar métricas."""

import argparse
import json
import re
from collections import Counter
from pathlib import Path


GID = re.compile(r"\[\*\*\]\s+\[(\d+):\d+:\d+\]")


def contar(carpeta):
    total = Counter()
    capturas = Counter()
    for log in carpeta.glob("*.log"):
        gids = Counter()
        with log.open(encoding="utf-8", errors="replace") as archivo:
            for linea in archivo:
                match = GID.search(linea)
                if match:
                    gids[match.group(1)] += 1
        total.update(gids)
        capturas.update(gids.keys())
    return total, capturas


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--resultados", type=Path, required=True)
    args = parser.parse_args()
    informe = {}
    for motor in ("snort", "suricata"):
        informe[motor] = {}
        for rs in ("RS1", "RS2", "RS4", "RS5", "RS7"):
            informe[motor][rs] = {}
            for tipo in ("Ataques", "Legitimo"):
                total, capturas = contar(args.resultados / motor / "logs" / rs / tipo)
                informe[motor][rs][tipo] = {"alertas_por_gid": total, "pcaps_con_gid": capturas}
    print(json.dumps(informe, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
