"""Genera la variante máxima CD de ET Open para el estudio Mobile."""

import argparse
import json
import re
from pathlib import Path


INICIO = re.compile(r"^\s*(alert|drop|reject|log|pass|sdrop)\s+", re.IGNORECASE)
SID = re.compile(r"\bsid\s*:\s*(\d+)\s*;")
DELETED = re.compile(r'\bmsg\s*:\s*"\s*(?:(?:ET|GPL)\s+)?DELETED\b', re.IGNORECASE)


def generar(origen):
    reglas = []
    sids = set()
    informe = {"activas": 0, "descomentadas": 0, "deleted_excluidas": 0, "duplicadas": 0, "sin_sid": 0}
    for original in origen.read_text(encoding="utf-8", errors="replace").splitlines():
        linea = original.strip()
        activa = bool(INICIO.match(linea))
        descomentada = not activa and linea.startswith("#") and bool(INICIO.match(linea[1:].strip()))
        if not (activa or descomentada):
            continue
        if descomentada:
            linea = linea[1:].strip()
        if DELETED.search(linea):
            informe["deleted_excluidas"] += 1
            continue
        sid = SID.search(linea)
        if not sid:
            informe["sin_sid"] += 1
            continue
        if sid.group(1) in sids:
            informe["duplicadas"] += 1
            continue
        sids.add(sid.group(1))
        reglas.append(linea)
        informe["activas" if activa else "descomentadas"] += 1
    informe["total"] = len(reglas)
    return reglas, informe


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--entrada", type=Path, required=True)
    parser.add_argument("--salida", type=Path, required=True)
    parser.add_argument("--reporte", type=Path, required=True)
    args = parser.parse_args()
    reglas, informe = generar(args.entrada)
    if not reglas:
        raise SystemExit("No se han encontrado reglas ET Open")
    args.salida.parent.mkdir(parents=True, exist_ok=True)
    args.reporte.parent.mkdir(parents=True, exist_ok=True)
    args.salida.write_text("\n".join(reglas) + "\n", encoding="utf-8")
    args.reporte.write_text(json.dumps(informe, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(informe, ensure_ascii=False))


if __name__ == "__main__":
    main()
