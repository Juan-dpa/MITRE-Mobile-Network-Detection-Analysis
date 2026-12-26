"""Forma los RS combinados concatenando logs de bases ya ejecutadas."""

import argparse
import json
from pathlib import Path
from parametros_mobile import RAIZ, nombres_pcaps


BASE = {"RS1": "talos", "RS2": "etopen", "RS4": "talos_cd", "RS5": "etopen_cd", "RS7": "echap"}


def fusionar(raiz, composicion, esperados=None):
    for rs, bases in composicion.items():
        if not rs.startswith("RS"):
            continue
        if rs in BASE:
            continue
        for tipo in ("Ataques", "Legitimo"):
            origenes = [raiz / "bases" / base / tipo for base in bases]
            if not all(p.is_dir() for p in origenes):
                raise FileNotFoundError(f"Faltan bases para {rs}/{tipo}: {origenes}")
            nombres = {p.name for p in origenes[0].glob("*.log")}
            if esperados is not None and nombres != esperados[tipo]:
                raise ValueError(f"PCAPs incompletos en {origenes[0]}: faltan {len(esperados[tipo] - nombres)}, sobran {len(nombres - esperados[tipo])}")
            for origen in origenes[1:]:
                if {p.name for p in origen.glob("*.log")} != nombres:
                    raise ValueError(f"PCAPs distintos entre bases de {rs}/{tipo}")
            destino = raiz / rs / tipo
            destino.mkdir(parents=True, exist_ok=True)
            for nombre in sorted(nombres):
                with (destino / nombre).open("w", encoding="utf-8") as salida:
                    for base, origen in zip(bases, origenes):
                        salida.write(f"# INICIO {base}\n")
                        contenido = (origen / nombre).read_text(encoding="utf-8", errors="replace")
                        salida.write(contenido)
                        if contenido and not contenido.endswith("\n"):
                            salida.write("\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--raiz", type=Path, required=True, help="resultados/<motor>/logs")
    parser.add_argument("--composicion", type=Path, required=True)
    parser.add_argument("--inventario", type=Path, default=RAIZ / "02-analysis/metadata/inventario/pcaps.csv")
    args = parser.parse_args()
    composicion = json.loads(args.composicion.read_text(encoding="utf-8"))
    definidos = {clave for clave in composicion if clave.startswith("RS")}
    if definidos != {f"RS{i}" for i in range(1, 10)}:
        parser.error(f"Composición RS1-RS9 incompleta: {sorted(definidos)}")
    fusionar(args.raiz, composicion, nombres_pcaps(args.inventario))


if __name__ == "__main__":
    main()
