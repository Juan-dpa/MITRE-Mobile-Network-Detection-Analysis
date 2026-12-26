"""Excluye únicamente SIDs que Suricata haya señalado como fallidos en -T."""

import argparse
import json
import re
from pathlib import Path


SID = re.compile(r"\bsid\s*:\s*(\d+)\s*;")
ERROR = re.compile(r"(?:Error|E:).*error parsing signature", re.IGNORECASE)


def sids_fallidos(log):
    fallidos = set()
    for linea in log.read_text(encoding="utf-8", errors="replace").splitlines():
        if ERROR.search(linea):
            sid = SID.search(linea)
            if sid:
                fallidos.add(sid.group(1))
    return fallidos


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--entrada", type=Path, required=True)
    parser.add_argument("--log", type=Path, required=True, help="suricata.log de la ejecución -T fallida")
    parser.add_argument("--salida", type=Path, required=True)
    parser.add_argument("--reporte", type=Path, required=True)
    args = parser.parse_args()
    fallidos = sids_fallidos(args.log)
    if not fallidos:
        raise SystemExit("El log no contiene SIDs de reglas fallidas; no se filtra nada")
    aceptadas = []
    retiradas = []
    for linea in args.entrada.read_text(encoding="utf-8", errors="replace").splitlines():
        sid = SID.search(linea) if not linea.lstrip().startswith("#") else None
        if sid and sid.group(1) in fallidos:
            retiradas.append(sid.group(1))
        else:
            aceptadas.append(linea)
    if set(retiradas) != fallidos:
        raise SystemExit(f"Faltan SIDs en el fichero de origen: {sorted(fallidos - set(retiradas))}")
    args.salida.parent.mkdir(parents=True, exist_ok=True)
    args.reporte.parent.mkdir(parents=True, exist_ok=True)
    args.salida.write_text("\n".join(aceptadas) + "\n", encoding="utf-8")
    informe = {"sids_excluidos": sorted(fallidos, key=int), "reglas_excluidas": len(retiradas),
               "motivo": "Reglas rechazadas por Suricata -T; comprobar de nuevo el fichero de salida con -T"}
    args.reporte.write_text(json.dumps(informe, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(informe, ensure_ascii=False))


if __name__ == "__main__":
    main()
