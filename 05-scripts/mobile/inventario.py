"""Inventaría entradas Mobile sin copiar ni abrir los PCAPs de gran tamaño."""

import argparse
import csv
from pathlib import Path


EXTENSIONES = {".pcap", ".pcapng"}
ATAQUES_ANTIGUOS = {"labsandroidstudio", "labspython", "phishing", "ss7"}


def capturas(raiz):
    return sorted(
        (p for p in raiz.rglob("*") if p.is_file() and p.suffix.lower() in EXTENSIONES),
        key=lambda p: str(p).lower(),
    )


def clasificar(relativo):
    partes = tuple(parte.lower() for parte in relativo.parts)
    if partes[:2] == ("clear", "pcaps") or partes[:1] == ("benigno",):
        return "benigno", "Benigno"
    if partes[:3] == ("attacks", "pcaps", "new"):
        return "ataque", "Ataque"
    if partes[:3] == ("attacks", "pcaps", "old"):
        return None  # versiones anteriores, fuera del experimento vigente
    if partes and partes[0] in ATAQUES_ANTIGUOS:
        return "ataque", relativo.parts[0]
    raise ValueError(f"PCAP en carpeta no clasificada: {relativo}")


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
        clasificacion = clasificar(relativo)
        if clasificacion is None:
            continue
        tipo, categoria = clasificacion
        filas.append({
            "tipo": tipo,
            "categoria": categoria,
            "pcap_id": str(relativo.with_suffix("")).replace("\\", "/"),
            "ruta_relativa": str(relativo).replace("\\", "/"),
            "bytes": ruta.stat().st_size,
        })

    ataques = sum(f["tipo"] == "ataque" for f in filas)
    benignos = sum(f["tipo"] == "benigno" for f in filas)
    if (ataques, benignos) != (33, 537):
        raise ValueError(f"Inventario incompleto o mezclado: {ataques} ataques y {benignos} benignos; se esperan 33 y 537")

    args.salida.parent.mkdir(parents=True, exist_ok=True)
    with args.salida.open("w", newline="", encoding="utf-8") as f:
        escritor = csv.DictWriter(f, fieldnames=["tipo", "categoria", "pcap_id", "ruta_relativa", "bytes"])
        escritor.writeheader()
        escritor.writerows(filas)

    print(f"Inventariados {ataques} PCAPs de ataque y {benignos} benignos: {args.salida}")


if __name__ == "__main__":
    main()
