"""Inventaría entradas Mobile sin copiar ni abrir los PCAPs de gran tamaño."""

import argparse
import csv
from pathlib import Path


EXTENSIONES = {".pcap", ".pcapng"}


def capturas(raiz):
    return sorted(
        (p for p in raiz.rglob("*") if p.is_file() and p.suffix.lower() in EXTENSIONES),
        key=lambda p: str(p).lower(),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pcaps", type=Path, required=True, help="Directorio PCAPs del TFG Mobile")
    parser.add_argument("--salida", type=Path, required=True, help="CSV de inventario")
    args = parser.parse_args()
    raiz = args.pcaps.resolve()
    if not raiz.is_dir():
        parser.error(f"No existe el directorio: {raiz}")

    filas = []
    for ruta in capturas(raiz):
        relativo = ruta.relative_to(raiz)
        categoria = relativo.parts[0]
        filas.append({
            "tipo": "benigno" if categoria.lower() == "benigno" else "ataque",
            "categoria": categoria,
            "pcap_id": str(relativo.with_suffix("")).replace("\\", "/"),
            "ruta_relativa": str(relativo).replace("\\", "/"),
            "bytes": ruta.stat().st_size,
        })

    args.salida.parent.mkdir(parents=True, exist_ok=True)
    with args.salida.open("w", newline="", encoding="utf-8") as f:
        escritor = csv.DictWriter(f, fieldnames=["tipo", "categoria", "pcap_id", "ruta_relativa", "bytes"])
        escritor.writeheader()
        escritor.writerows(filas)

    ataques = sum(f["tipo"] == "ataque" for f in filas)
    benignos = len(filas) - ataques
    print(f"Inventariados {ataques} PCAPs de ataque y {benignos} benignos: {args.salida}")


if __name__ == "__main__":
    main()
