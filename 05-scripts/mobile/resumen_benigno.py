"""Consolida los logs benignos del pipeline Mobile: una fila por RS."""

import argparse
import csv
import re
from pathlib import Path
from parametros_mobile import RAIZ, nombres_pcaps


SID = re.compile(r"\[\*\*\]\s+\[\d+:(\d+):\d+\]")
PRIORIDAD = re.compile(r"\[Priority:\s*(\d+)\]", re.IGNORECASE)
FLUJO = re.compile(r"\{(.*?)\}\s+(\S+)\s+->\s+(\S+)")


def resumir(rs_dir, esperados=None):
    carpeta = rs_dir / "Legitimo"
    logs = sorted(carpeta.glob("*.log")) if carpeta.is_dir() else []
    if not logs:
        raise ValueError(f"Faltan logs benignos en {carpeta}")
    if esperados is not None and {p.name for p in logs} != esperados:
        raise ValueError(f"PCAPs benignos incompletos en {carpeta}: faltan {len(esperados - {p.name for p in logs})}, sobran {len({p.name for p in logs} - esperados)}")
    alertas = 0
    sids = set()
    flujos_alertados = set()
    sid_flujo = set()
    for log in logs:
        with log.open(encoding="utf-8", errors="replace") as f:
            for linea in f:
                sid = SID.search(linea)
                prioridad = PRIORIDAD.search(linea)
                if not (sid and prioridad):
                    continue
                alertas += 1
                sids.add(sid.group(1))
                flujo = FLUJO.search(linea)
                if flujo:
                    extremos = tuple(sorted((flujo.group(2), flujo.group(3))))
                    clave = (log.stem, flujo.group(1).strip(), *extremos)
                else:
                    clave = (log.stem, linea.strip())
                flujos_alertados.add(clave)
                sid_flujo.add((clave, sid.group(1)))
    return {
        "ruleset": rs_dir.name,
        "pcaps_procesados": len(logs),
        "alertas": alertas,
        "sids_unicos": len(sids),
        "flujos_alertados": len(flujos_alertados),
        "alertas_distintas_por_flujo": len(sid_flujo),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--logs", type=Path, required=True, help="Carpeta que contiene RS1/Legitimo, etc.")
    parser.add_argument("--salida", type=Path, required=True)
    parser.add_argument("--inventario", type=Path, default=RAIZ / "02-analysis/metadata/inventario/pcaps.csv")
    args = parser.parse_args()
    directorios = sorted(p for p in args.logs.glob("RS*") if p.is_dir())
    if not directorios:
        parser.error(f"No hay directorios RS en {args.logs}")
    esperados = nombres_pcaps(args.inventario)["Legitimo"]
    filas = [resumir(p, esperados) for p in directorios]
    args.salida.parent.mkdir(parents=True, exist_ok=True)
    with args.salida.open("w", newline="", encoding="utf-8") as f:
        escritor = csv.DictWriter(f, fieldnames=list(filas[0]))
        escritor.writeheader()
        escritor.writerows(filas)
    print(f"Escrito un resultado benigno por RS en {args.salida}")


if __name__ == "__main__":
    main()
