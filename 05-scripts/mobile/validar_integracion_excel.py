"""Compara resultados de un libro Mobile previo y otro con Suricata integrada.

Se comparan valores recalculados, no solo el texto de las fórmulas. El origen
contiene las hojas Suricata separadas; el destino contiene ambos motores en
las hojas originales. No modifica ningún libro.
"""

import argparse
import math
from pathlib import Path

from openpyxl import load_workbook
from openpyxl.utils import column_index_from_string as col


NIVELES = [
    ("T2 (At) S<=4, FG>=1", "T4 (Rend) S<=4, FG>=1", "T5 (Pru) S<=4,FG>=1",
     "Suricata T2 P4 FG1", "Suricata T4 P4 FG1", "Suricata T5 P4 FG1"),
    ("T2 (At) S<=3, FG>=2", "T4 (Rend) S<=3, FG>=2", "T5 (Pru) S<=3,FG>=2",
     "Suricata T2 P3 FG2", "Suricata T4 P3 FG2", "Suricata T5 P3 FG2"),
    ("T2 (At) S<=2, FG>=3", "T4 (Rend) S<=2, FG>=3", "T5 (Pru) S<=2,FG>=3",
     "Suricata T2 P2 FG3", "Suricata T4 P2 FG3", "Suricata T5 P2 FG3"),
    ("T2 (At) S<=1, FG>=4", "T4 (Rend) S<=1, FG>=4", "T5 (Pru) S<=1,FG>=4",
     "Suricata T2 P1 FG4", "Suricata T4 P1 FG4", "Suricata T5 P1 FG4"),
]


def igual(a, b):
    if a in (None, "") and b in (None, ""):
        return True
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return math.isclose(a, b, rel_tol=1e-10, abs_tol=1e-10)
    return a == b


def comparar(origen, destino, hoja_origen, hoja_destino, filas, inicio_origen,
            inicio_destino, ancho):
    a, b = origen[hoja_origen], destino[hoja_destino]
    n = 0
    for fila in filas:
        ca = next(a.iter_rows(min_row=fila, max_row=fila,
                              min_col=inicio_origen, max_col=inicio_origen + ancho - 1,
                              values_only=True))
        cb = next(b.iter_rows(min_row=fila, max_row=fila,
                              min_col=inicio_destino, max_col=inicio_destino + ancho - 1,
                              values_only=True))
        for i, (va, vb) in enumerate(zip(ca, cb)):
            if not igual(va, vb):
                raise AssertionError((hoja_origen, hoja_destino, fila, i, va, vb))
            n += 1
    return n


def validar(antes, despues):
    a = load_workbook(antes, read_only=True, data_only=True)
    b = load_workbook(despues, read_only=True, data_only=True)
    n = 0
    def c(*args):
        nonlocal n
        n += comparar(a, b, *args)

    c("(A) Ataques", "(A) Ataques", range(3, 39), 1, 1, 25)
    c("(A) Ataques", "(A) Ataques", range(3, 39), col("AA"), col("AA"), 27)
    for fila in range(3, 39):
        nota = b["(A) Ataques"][f"Z{fila}"].value
        if not isinstance(nota, str) or "Snort y Suricata" not in nota:
            raise AssertionError(("nota IDS", fila, nota))
    c("(A) Ataques", "(A) Ataques", range(3, 39), col("BB"), col("BB"), 225)
    c("(A) Ataques Suricata", "(A) Ataques", range(3, 39), col("BB"), col("JS"), 225)
    c("(A) Ataques", "(A) Ataques", range(3, 39), col("JS"), col("SJ"), 253)
    c("(B) Legitimo", "(B) Legitimo", [3], 1, 1, 6)
    c("(B) Legitimo", "(B) Legitimo", [3], col("G"), col("G"), 270)
    c("(B) Legitimo Suricata", "(B) Legitimo", [3], col("G"), col("JQ"), 270)
    c("(B) Legitimo", "(B) Legitimo", [3], col("JQ"), col("UA"), 138)
    c("Tabla 2 - Ataques detec (Imple)", "Tabla 2 - Ataques detec (Imple)",
      range(3, 39), 1, 1, 5)
    c("Tabla 2 - Ataques detec (Imple)", "Tabla 2 - Ataques detec (Imple)",
      range(3, 39), col("F"), col("F"), 45)
    c("Tabla 2 - Suricata", "Tabla 2 - Ataques detec (Imple)",
      range(3, 39), col("F"), col("AY"), 45)
    c("Tabla 2 - Ataques detec (Imple)", "Tabla 2 - Ataques detec (Imple)",
      range(3, 39), col("AY"), col("CR"), 22)
    for filas in (range(4, 12), range(16, 24), range(28, 36), range(40, 48)):
        c("Tabla 3 (Legítimo)", "Tabla 3 (Legítimo)", filas, col("B"), col("B"), 9)
        c("Tabla 3 - Suricata", "Tabla 3 (Legítimo)", filas, col("B"), col("K"), 9)
        if filas.start != 4:
            c("Tabla 3 (Legítimo)", "Tabla 3 (Legítimo)", filas, col("K"), col("T"), 4)
    # La primera tabla FG/PA corrige ceros aparentes heredados: con entradas
    # NGFW todavía vacías, la salida debe ser vacía, no un cero medido.
    for fila in (4, 6, 7, 8, 9, 10, 11):
        for columna in range(col("T"), col("W") + 1):
            valor = b["Tabla 3 (Legítimo)"].cell(fila, columna).value
            if valor not in (None, ""):
                raise AssertionError(("NGFW pendiente", fila, columna, valor))
    c("Tabla 3 (Legítimo)", "Tabla 3 (Legítimo)", range(52, 60), col("K"), col("T"), 4)
    for t2, t4, t5, s2, s4, s5 in NIVELES:
        c(t2, t2, list(range(3, 11)) + [28], 1, 1, 6)
        c(t2, t2, list(range(3, 11)) + [28], col("G"), col("G"), 54)
        c(s2, t2, list(range(3, 11)) + [28], col("G"), col("BI"), 54)
        c(t2, t2, list(range(3, 11)) + [28], col("BI"), col("DK"), 22)
        c(t4, t4, range(6, 27), col("B"), col("B"), 9)
        c(s4, t4, range(6, 27), col("B"), col("K"), 9)
        c(t4, t4, range(6, 27), col("K"), col("T"), 4)
        for filas in (range(5, 14), range(36, 42)):
            c(t5, t5, filas, col("B"), col("B"), 9)
            c(s5, t5, filas, col("B"), col("K"), 9)
            c(t5, t5, filas, col("K"), col("T"), 4)
    for filas in (range(7, 16), range(29, 38), range(51, 60), range(73, 82)):
        c("Resumen IDS", "Resumen IDS", filas, 1, 1, 5)
    a.close()
    b.close()
    return n


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--antes", type=Path, required=True)
    p.add_argument("--despues", type=Path, required=True)
    args = p.parse_args()
    print(f"PARIDAD_OK: {validar(args.antes, args.despues)} celdas comparadas")
