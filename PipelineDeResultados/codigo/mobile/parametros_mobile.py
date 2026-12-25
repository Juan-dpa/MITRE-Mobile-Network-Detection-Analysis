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
    return carpeta_logs("snort")


def carpeta_logs(motor):
    if motor not in {"snort", "suricata"}:
        raise ValueError(f"Motor no soportado: {motor}")
    carpeta = RAIZ / "resultados" / motor / "logs"
    if not carpeta.is_dir():
        raise FileNotFoundError(f"Primero ejecuta los RS de {motor}: {carpeta}")
    return carpeta


def validar_logs_completos(carpeta, inventario=RAIZ / "inventario/pcaps.csv"):
    """Impide calcular métricas con una matriz parcial o restos de otra corrida."""
    esperados = nombres_pcaps(inventario)
    for numero in range(1, 10):
        for tipo, nombres in esperados.items():
            directorio = Path(carpeta) / f"RS{numero}" / tipo
            encontrados = {p.name for p in directorio.glob("*.log")} if directorio.is_dir() else set()
            if encontrados != nombres:
                raise ValueError(
                    f"Logs incompletos en {directorio}: "
                    f"faltan {len(nombres - encontrados)}, sobran {len(encontrados - nombres)}"
                )
