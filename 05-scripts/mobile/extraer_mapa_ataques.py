"""Extrae la relación PCAP-técnica del Excel Mobile sin modificar el libro."""

import argparse
import csv
import hashlib
import json
import re
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

from parametros_mobile import RAIZ


MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PACK_REL = "http://schemas.openxmlformats.org/package/2006/relationships"


def valores_hoja(libro, nombre_hoja):
    with zipfile.ZipFile(libro) as zip_excel:
        principal = ET.fromstring(zip_excel.read("xl/workbook.xml"))
        hoja = next(
            (h for h in principal.findall(f".//{{{MAIN}}}sheet") if h.get("name") == nombre_hoja),
            None,
        )
        if hoja is None:
            raise ValueError(f"No existe la hoja {nombre_hoja!r} en {libro}")
        relacion = hoja.get(f"{{{REL}}}id")
        relaciones = ET.fromstring(zip_excel.read("xl/_rels/workbook.xml.rels"))
        destino = next(r.get("Target") for r in relaciones.findall(f"{{{PACK_REL}}}Relationship") if r.get("Id") == relacion)
        ruta = destino.lstrip("/") if destino.startswith("/") else "xl/" + destino
        compartidas = []
        if "xl/sharedStrings.xml" in zip_excel.namelist():
            cadenas = ET.fromstring(zip_excel.read("xl/sharedStrings.xml"))
            compartidas = [
                "".join(t.text or "" for t in item.iter(f"{{{MAIN}}}t"))
                for item in cadenas.findall(f"{{{MAIN}}}si")
            ]
        contenido = ET.fromstring(zip_excel.read(ruta))
        for fila in contenido.findall(f".//{{{MAIN}}}sheetData/{{{MAIN}}}row"):
            celdas = {}
            for celda in fila.findall(f"{{{MAIN}}}c"):
                valor = celda.find(f"{{{MAIN}}}v")
                inline = celda.find(f"{{{MAIN}}}is")
                texto = valor.text if valor is not None else ""
                if celda.get("t") == "s" and texto:
                    texto = compartidas[int(texto)]
                elif inline is not None:
                    texto = "".join(t.text or "" for t in inline.iter(f"{{{MAIN}}}t"))
                columna = re.match(r"[A-Z]+", celda.get("r", ""))
                if columna:
                    celdas[columna.group()] = texto or ""
            yield int(fila.get("r")), celdas


def extraer(libro, inventario):
    with Path(inventario).open(newline="", encoding="utf-8") as archivo:
        pcaps = {Path(fila["ruta_relativa"]).name for fila in csv.DictReader(archivo) if fila["tipo"] == "ataque"}
    filas = []
    for numero, celdas in valores_hoja(libro, "(A) Ataques"):
        pcap = celdas.get("M", "").strip()
        if pcap not in pcaps:
            continue
        tecnica = celdas.get("F", "").strip()
        subtecnica = celdas.get("H", "").strip()
        if not re.fullmatch(r"T\d{4}", tecnica):
            raise ValueError(f"Técnica no válida en fila {numero}: {tecnica!r}")
        efectiva = subtecnica if re.fullmatch(r"T\d{4}\.\d{3}", subtecnica) else tecnica
        filas.append((numero, pcap, tecnica, efectiva))
    encontrados = {fila[1] for fila in filas}
    if encontrados != pcaps:
        raise ValueError(f"Mapa incompleto: faltan {sorted(pcaps - encontrados)}, sobran {sorted(encontrados - pcaps)}")
    if len(filas) != len(pcaps):
        raise ValueError("Cada PCAP debe tener exactamente una fila principal; registrar las técnicas colaterales en el Excel")
    return filas


def sha256(ruta):
    digest = hashlib.sha256()
    with Path(ruta).open("rb") as archivo:
        for bloque in iter(lambda: archivo.read(1024 * 1024), b""):
            digest.update(bloque)
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--excel", type=Path, required=True, help="Libro Mobile vigente; se lee sin modificarlo")
    parser.add_argument("--inventario", type=Path, default=RAIZ / "02-analysis/metadata/inventario/pcaps.csv")
    parser.add_argument("--salida", type=Path, default=RAIZ / "02-analysis/metadata/inventario/mapa_ataques_tecnicas.csv")
    args = parser.parse_args()
    filas = extraer(args.excel, args.inventario)
    args.salida.parent.mkdir(parents=True, exist_ok=True)
    with args.salida.open("w", newline="", encoding="utf-8") as archivo:
        escritor = csv.writer(archivo)
        escritor.writerow(["fila_excel", "pcap", "tecnica", "tecnica_efectiva"])
        escritor.writerows(filas)
    fuente = {
        "excel": args.excel.name,
        "excel_sha256": sha256(args.excel),
        "inventario_sha256": sha256(args.inventario),
        "filas": len(filas),
        "pcaps": len({fila[1] for fila in filas}),
    }
    args.salida.with_suffix(".fuente.json").write_text(json.dumps(fuente, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Mapa de {len(filas)} filas académicas y {len({fila[1] for fila in filas})} PCAPs: {args.salida}")


if __name__ == "__main__":
    main()
