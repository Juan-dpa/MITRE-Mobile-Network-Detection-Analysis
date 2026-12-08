"""Parámetros del estudio Mobile calculados a partir de sus inventarios."""

import csv
import json
from pathlib import Path


RAIZ = Path(__file__).resolve().parents[2]


def cargar_totales():
    denominador = json.loads((RAIZ / "inventario/denominador_benigno.json").read_text(encoding="utf-8"))
    with (RAIZ / "inventario/pcaps.csv").open(newline="", encoding="utf-8") as archivo:
        ataques = sum(fila["tipo"] == "ataque" for fila in csv.DictReader(archivo))
    flujos = int(denominador["flujos_benignos"])
    if ataques <= 0 or flujos <= 0:
        raise ValueError("El inventario Mobile no contiene ataques o flujos benignos")
    return ataques, flujos


def nombres_pcaps(inventario=RAIZ / "inventario/pcaps.csv"):
    nombres = {"Ataques": set(), "Legitimo": set()}
    with Path(inventario).open(newline="", encoding="utf-8") as archivo:
        for fila in csv.DictReader(archivo):
            tipo = "Legitimo" if fila["tipo"] == "benigno" else "Ataques"
            nombre = Path(fila["ruta_relativa"]).stem + ".log"
            if nombre in nombres[tipo]:
                raise ValueError(f"Nombre duplicado de log en inventario: {tipo}/{nombre}")
            nombres[tipo].add(nombre)
    return nombres


def carpeta_logs_snort():
    carpeta = RAIZ / "resultados/snort/logs"
    if not carpeta.is_dir():
        raise FileNotFoundError(f"Primero ejecuta los RS de Snort: {carpeta}")
    return carpeta
