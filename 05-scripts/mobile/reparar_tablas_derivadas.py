"""Repara las tablas T2/T4/T5 Mobile sin alterar las entradas ni los gráficos.

La plantilla ICS tenía 25 técnicas y total en la fila 79. Mobile tiene ocho
técnicas en filas 3:10 y total en fila 28. El pruning no se ha ejecutado en
Mobile; sus resultados numéricos heredados se dejan vacíos.
"""

import argparse
import json
import re
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

from openpyxl import load_workbook
from openpyxl.formula.translate import Translator
from openpyxl.utils import get_column_letter

from actualizar_excel_mobile import Q, celda, escribir, hoja, rutas_hojas, serializar_hoja
from volcar_resultados_excel_integrado import limitar_criterios_cortafuegos


MOTORES = {
    "snort": [
        ("T2 (At) S<=4, FG>=1", "T4 (Rend) S<=4, FG>=1", "T5 (Pru) S<=4,FG>=1"),
        ("T2 (At) S<=3, FG>=2", "T4 (Rend) S<=3, FG>=2", "T5 (Pru) S<=3,FG>=2"),
        ("T2 (At) S<=2, FG>=3", "T4 (Rend) S<=2, FG>=3", "T5 (Pru) S<=2,FG>=3"),
        ("T2 (At) S<=1, FG>=4", "T4 (Rend) S<=1, FG>=4", "T5 (Pru) S<=1,FG>=4"),
        ("T2 (At) FG>=5", "T4 (Rend) FG>=5", "T5 (Pru) FG>=5"),
    ],
    "suricata": [
        ("Suricata T2 P4 FG1", "Suricata T4 P4 FG1", "Suricata T5 P4 FG1"),
        ("Suricata T2 P3 FG2", "Suricata T4 P3 FG2", "Suricata T5 P3 FG2"),
        ("Suricata T2 P2 FG3", "Suricata T4 P2 FG3", "Suricata T5 P2 FG3"),
        ("Suricata T2 P1 FG4", "Suricata T4 P1 FG4", "Suricata T5 P1 FG4"),
        ("Suricata T2 FG5", "Suricata T4 FG5", "Suricata T5 FG5"),
    ],
}
FG_GRUPOS = [
    ("BI", "BM", "BL", "KA", "KY"),
    ("BN", "BS", "BR", "JS", "LX"),
    ("BT", "BX", "BW", "MG", "NE"),
    ("BY", "CD", "CC", "LY", "TK"),
]
FG5_GRUPOS = [
    ("AZ", "BD", "BC"),
    ("BE", "BJ", "BI"),
    ("BK", "BO", "BN"),
    ("BP", "BU", "BT"),
]
BENIGNO_FILAS = [(4, 5, 8, 9), (16, 17, 20, 21), (28, 29, 32, 33),
                 (40, 41, 44, 45), (52, 53, 56, 57)]


def formula_actual(root, ref):
    f = celda(root, ref).find(Q("f"))
    return f.text if f is not None else None


def poner_formula(root, ref, expresion):
    c = celda(root, ref)
    for elemento in list(c):
        c.remove(elemento)
    c.attrib.pop("t", None)
    ET.SubElement(c, Q("f")).text = expresion.removeprefix("=")


def vaciar_celda_existente(c):
    for elemento in list(c):
        c.remove(elemento)
    c.attrib.pop("t", None)


def expandir_compartidas(root):
    """Convierte fórmulas compartidas en equivalentes explícitas.

    Modificar la fórmula maestra y dejar celdas seguidoras con ``si`` haría
    que Excel reparase o rechazase el libro. Openpyxl usa la misma traslación
    para leer esas seguidoras; aquí se conserva su fórmula efectiva.
    """
    maestras = {}
    celdas = list(root.iter(Q("c")))
    for c in celdas:
        f = c.find(Q("f"))
        if f is not None and f.attrib.get("t") == "shared" and f.text:
            maestras[f.attrib["si"]] = (c.attrib["r"], f.text)
    total = 0
    for c in celdas:
        f = c.find(Q("f"))
        if f is None or f.attrib.get("t") != "shared":
            continue
        if not f.text:
            si = f.attrib["si"]
            if si not in maestras:
                raise ValueError(f"Fórmula compartida sin maestra: {si}")
            origen, expresion = maestras[si]
            f.text = Translator("=" + expresion, origin=origen).translate_formula(c.attrib["r"])[1:]
        f.attrib.clear()
        cache = c.find(Q("v"))
        if cache is not None:
            c.remove(cache)
        total += 1
    return total


def vaciar_rango(root, filas, columna_inicial=2, columna_final=14):
    total = 0
    data = root.find(Q("sheetData"))
    for row in data.findall(Q("row")):
        numero = int(row.attrib["r"])
        if numero not in filas:
            continue
        for c in row.findall(Q("c")):
            match = re.match(r"[A-Z]+", c.attrib["r"])
            indice = 0
            for letra in match.group():
                indice = indice * 26 + ord(letra) - 64
            if columna_inicial <= indice <= columna_final and len(c):
                era_formula = c.find(Q("f")) is not None
                vaciar_celda_existente(c)
                if era_formula:
                    # calcChain.xml contiene esta dirección: mantener una
                    # fórmula vacía evita dejar la cadena de cálculo rota.
                    ET.SubElement(c, Q("f")).text = '""'
                total += 1
    return total


def referir_hoja(nombre, ref):
    return f"'{nombre}'!{ref}"


def validar_plantilla(libro):
    for motor, niveles in MOTORES.items():
        for t2, t4, t5 in niveles:
            if libro[t2]["A28"].value != "TOTAL" or libro[t2]["D79"].value is not None:
                raise ValueError(f"El total de {t2} ya no está en la fila 28")
            tecnicas = [libro[t2][f"B{r}"].value for r in range(3, 11)]
            if len(set(tecnicas)) != 8 or any(x is None for x in tecnicas):
                raise ValueError(f"Las ocho técnicas Mobile no están completas en {t2}")
            if not (libro[t4]["B3"].value or "").endswith("!$E$79"):
                raise ValueError(f"La plantilla de {t4} ya fue reparada o cambió")
            if libro[t5]["B27"].value != 0.4219689467106597:
                raise ValueError(f"El resultado ICS de {t5} ya cambió; revisar manualmente")


def reparar_t2(root, nivel, tabla2, ataques):
    # Las filas 11:27 no representan técnicas Mobile. Las fórmulas quedan
    # disponibles si el inventario crece, pero ahora muestran vacío.
    for r in range(11, 28):
        for indice in range(3, 83):
            ref = f"{get_column_letter(indice)}{r}"
            anterior = formula_actual(root, ref)
            if anterior is not None:
                poner_formula(root, ref, f'IF($B{r}="","",{anterior})')

    if nivel < 4:
        # Los 9 RS son seis columnas por grupo. Solo el porcentaje requiere
        # ponderar por el número de filas académicas de cada técnica.
        for rs in range(9):
            pct = get_column_letter(10 + 6 * rs)
            poner_formula(root, f"{pct}28",
                          f'IF($D$28=0,"",SUMPRODUCT($D$3:$D$10,{pct}3:{pct}10)/$D$28)')
        # Los 4 grupos FG/PA tienen cinco, seis, cinco y seis campos.
        for inicio, final, pct, raw_ini, raw_fin in FG_GRUPOS:
            if nivel == 0:
                bruto = referir_hoja(ataques, f"${raw_ini}$3:${raw_fin}$38")
                for r in range(3, 11):
                    for indice in range(_col(inicio), _col(final) + 1):
                        col = get_column_letter(indice)
                        ref = f"{col}{r}"
                        anterior = formula_actual(root, ref)
                        if anterior is not None:
                            poner_formula(root, ref,
                                          f'IF(COUNT({bruto})=0,"",IFERROR({anterior},""))')
            completos = f"COUNT({pct}3:{pct}10)=8"
            for indice in range(_col(inicio), _col(final) + 1):
                col = get_column_letter(indice)
                if col == pct:
                    calculo = f"SUMPRODUCT($D$3:$D$10,{col}3:{col}10)/$D$28"
                else:
                    calculo = f"SUM({col}3:{col}10)"
                poner_formula(root, f"{col}28",
                              f'IF(AND({completos},$D$28>0),{calculo},"")')
    else:
        # En FG>=5 no existe configuración RS; sus totales heredados eran
        # ceros aparentes, por lo que se dejan vacíos.
        for indice in range(7, _col("AY") + 1):
            ref = f"{get_column_letter(indice)}28"
            if formula_actual(root, ref) is not None:
                poner_formula(root, ref, '""')
        for inicio, final, pct in FG5_GRUPOS:
            completos = f"COUNT({pct}3:{pct}10)=8"
            for indice in range(_col(inicio), _col(final) + 1):
                col = get_column_letter(indice)
                calculo = (f"SUMPRODUCT($D$3:$D$10,{col}3:{col}10)/$D$28"
                           if col == pct else f"SUM({col}3:{col}10)")
                poner_formula(root, f"{col}28",
                              f'IF(AND({completos},$D$28>0),{calculo},"")')
    # La antigua columna de flujos detectados estimaba flujos × detección
    # por PCAP. Se retira del estudio, también de los rótulos.
    if nivel < 4:
        for inicio in (7, 61):
            for rs in range(9):
                col = inicio + rs * 6 + 4
                vaciar_rango(root, range(2, 29), col, col)
                sid = get_column_letter(inicio + rs * 6 + 2)
                escribir(root, f"{sid}2", "Suma #SID por PCAP (hist.)")


def _col(nombre):
    n = 0
    for letra in nombre:
        n = n * 26 + ord(letra) - 64
    return n


def metricas_t4(t2, tabla3, col, alerta, distinta, pct, filas_benignas, pendiente):
    benignas_alertas, benignas_distintas, fp, tn = filas_benignas
    t = lambda ref: referir_hoja(t2, ref)
    b = lambda ref: referir_hoja(tabla3, ref)
    d28 = t("$D$28")
    base = {
        7: f"SUMPRODUCT({t('$D$3:$D$10')},{t(f'{pct}3:{pct}10')})",
        9: f"{d28}-{col}7",
        10: t(f"{alerta}28"),
        11: t(f"{distinta}28"),
        12: b(f"{col}{fp}"),
        13: b(f"{col}{tn}"),
        14: b(f"{col}{benignas_alertas}"),
        16: b(f"{col}{benignas_distintas}"),
        17: f'IF(AND(ISNUMBER({col}7),{d28}>0),{col}7/{d28},"")',
        18: f'IF(AND(ISNUMBER({col}12),$B$4>0),{col}12/$B$4,"")',
        19: f'IF(AND(ISNUMBER({col}12),$B$4>0),{col}12/$B$4,"")',
        20: (f'IF(AND(ISNUMBER({col}17),ISNUMBER({col}19),'
             f'{col}17>=0,{col}17<=1,{col}19>=0,{col}19<=1),'
             f'SQRT({col}17*(1-{col}19)),"")'),
        26: f'IF(AND(ISNUMBER({col}11),{col}11>0),{col}16/{col}11,"")',
    }
    if pendiente:
        puerta = f"AND(ISNUMBER({t(f'{pct}28')}),ISNUMBER({b(f'{col}{benignas_distintas}')}))"
        return {r: f'IF({puerta},{formula},"")' for r, formula in base.items()}
    return base


def reparar_t4(root, nivel, t2, tabla3):
    poner_formula(root, "B3", referir_hoja(t2, "$E$28"))
    # B4 conserva el único denominador benigno, común a RS1-RS9 y FG/PA.
    for indice in range(2, 15):
        col = get_column_letter(indice)
        if indice <= 10 and nivel == 4:
            vaciar_rango(root, range(6, 27), indice, indice)
            continue
        if indice <= 10:
            inicio = 7 + (indice - 2) * 6
            alerta = get_column_letter(inicio)
            distinta = get_column_letter(inicio + 1)
            pct = get_column_letter(inicio + 3)
            pendiente = False
        else:
            grupo = FG5_GRUPOS[indice - 11] if nivel == 4 else FG_GRUPOS[indice - 11]
            inicio = _col(grupo[0])
            alerta = get_column_letter(inicio)
            distinta = get_column_letter(inicio + 1)
            pct = grupo[2]
            pendiente = True
        for fila, expresion in metricas_t4(t2, tabla3, col, alerta, distinta, pct,
                                          BENIGNO_FILAS[nivel], pendiente).items():
            poner_formula(root, f"{col}{fila}", expresion)
    vaciar_rango(root, (6, 8, 15, 21, 22, 23, 24, 25), 1, 23)
    escribir(root, "A17", "Detección por filas PCAP")
    escribir(root, "A20", "GM (filas PCAP / flujos benignos)")
    escribir(root, "A26", "FTTAR (alertas correladas FP / TP)")
    escribir(root, "A40", "FTTAR (False-to-True Alert Ratio):")
    escribir(root, "E40", "FTTAR =")
    escribir(root, "C42", "(salvo FPR y FTTAR, que interesan próximos a 0)")


def enlace_t5(t4, col, fila):
    ref = referir_hoja(t4, f"{col}{fila}")
    return f'IF(ISNUMBER({ref}),{ref},"")'


def reparar_t5(root, nivel, t4):
    # Los valores fijos de pruning son del estudio ICS. Mobile aún no ha
    # ejecutado el optimizador; no se sustituye por cero ni por estimaciones.
    borradas = vaciar_rango(root, list(range(27, 35)) + list(range(54, 62)) +
                           list(range(64, 89)))
    escribir(root, "A14", "Conservative pruning — pendiente de optimización Mobile")
    escribir(root, "A42", "Aggressive pruning — pendiente de optimización Mobile")
    for indice in range(2, 15):
        col = get_column_letter(indice)
        if indice <= 10 and nivel == 4:
            vaciar_rango(root, list(range(5, 14)) + list(range(36, 42)), indice, indice)
            continue
        t = lambda fila: referir_hoja(t4, f"{col}{fila}")
        formulas = {
            5: enlace_t5(t4, col, 20),
            6: f'IF(AND(ISNUMBER({t(10)}),ISNUMBER({t(14)})),{t(10)}+{t(14)},"")',
            7: enlace_t5(t4, col, 17),
            8: enlace_t5(t4, col, 10),
            9: enlace_t5(t4, col, 11),
            10: enlace_t5(t4, col, 14),
            11: enlace_t5(t4, col, 16),
            12: enlace_t5(t4, col, 26),
            13: enlace_t5(t4, col, 26),
            37: f'IF(ISNUMBER({col}6),{col}6,"")',
            38: enlace_t5(t4, col, 17),
            39: enlace_t5(t4, col, 10),
            40: enlace_t5(t4, col, 14),
            41: enlace_t5(t4, col, 26),
        }
        if indice >= 11:
            puerta = f"ISNUMBER({t(17)})"
            formulas = {r: f'IF({puerta},{expr},"")' for r, expr in formulas.items()}
        for fila, expresion in formulas.items():
            poner_formula(root, f"{col}{fila}", expresion)
    vaciar_rango(root, (13, 16, 25, 34, 36, 52, 54, 61), 1, 23)
    vaciar_rango(root, (51,), 2, 23)
    escribir(root, "A51", "#Alertas FP (Different/Flow)")
    for fila in (12, 26, 41, 53):
        escribir(root, f"A{fila}", "FTTAR (alertas correladas FP / TP)")
    return borradas


def reparar(entrada, salida):
    if entrada.resolve() == salida.resolve():
        raise ValueError("La entrada y salida deben ser distintas")
    lectura = load_workbook(entrada, read_only=True, data_only=False)
    validar_plantilla(lectura)
    lectura.close()
    with zipfile.ZipFile(entrada) as origen:
        rutas = rutas_hojas(origen)
        modificadas = {}
        poda_borrada = 0
        for motor, niveles in MOTORES.items():
            tabla3 = "Tabla 3 (Legítimo)" if motor == "snort" else "Tabla 3 - Suricata"
            tabla2 = "Tabla 2 - Ataques detec (Imple)" if motor == "snort" else "Tabla 2 - Suricata"
            for nivel, (n_t2, n_t4, n_t5) in enumerate(niveles):
                ataque = hoja(origen, rutas[n_t2])
                expandir_compartidas(ataque)
                reparar_t2(ataque, nivel, tabla2, "(A) Ataques")
                modificadas[rutas[n_t2]] = serializar_hoja(ataque)
                rendimiento = hoja(origen, rutas[n_t4])
                expandir_compartidas(rendimiento)
                reparar_t4(rendimiento, nivel, n_t2, tabla3)
                modificadas[rutas[n_t4]] = serializar_hoja(rendimiento)
                poda = hoja(origen, rutas[n_t5])
                expandir_compartidas(poda)
                poda_borrada += reparar_t5(poda, nivel, n_t4)
                modificadas[rutas[n_t5]] = serializar_hoja(poda)
        legitimo = hoja(origen, rutas["Tabla 3 (Legítimo)"])
        limitar_criterios_cortafuegos(rutas, modificadas, legitimo)
        modificadas[rutas["Tabla 3 (Legítimo)"]] = serializar_hoja(legitimo)
        salida.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(salida, "w") as destino:
            for item in origen.infolist():
                destino.writestr(item, modificadas.get(item.filename, origen.read(item.filename)))
    return {"hojas": len(modificadas), "celdas_pruning_ics_vaciadas": poda_borrada,
            "partes_modificadas": sorted(modificadas)}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--entrada", type=Path, required=True)
    p.add_argument("--salida", type=Path, required=True)
    args = p.parse_args()
    print(json.dumps(reparar(args.entrada, args.salida), ensure_ascii=False))


if __name__ == "__main__":
    main()
