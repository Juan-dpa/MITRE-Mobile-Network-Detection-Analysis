"""Volcado histórico al libro Mobile previo a la integración de Suricata.

Solo modifica las hojas de entradas IDS, Tabla 2, Tabla 3 y el indicador de
recálculo. Requiere métricas ya auditadas por preparar_metricas_excel.py y un
libro sin resultados con las antiguas pestañas Suricata separadas. No sirve
para sobrescribir el libro integrado actual.
"""

import argparse
import csv
import json
import re
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

from openpyxl import load_workbook
from openpyxl.utils import get_column_letter

from actualizar_excel_mobile import Q, celda, escribir, hoja, rutas_hojas, serializar_hoja


PATRON_REFERENCIA = re.compile(r"(?P<prefijo>'\(A\) Ataques(?: Suricata)?'!)(?P<absoluto>\$?)(?P<columna>[A-Z]+)(?P<fila>\d+)")
FILA_TOPE = 88


def texto_sids(metricas, con_recuento):
    elementos = metricas["sids"]
    if con_recuento:
        return ", ".join(f"{sid} ({n})" for sid, n in elementos) or "—"
    return ", ".join(sid for sid, _ in elementos) or "—"


def dato(celda_xml):
    formula = celda_xml.find(Q("f"))
    if formula is not None:
        return "=" + (formula.text or "")
    en_linea = celda_xml.find(Q("is"))
    if en_linea is not None:
        return "".join(en_linea.itertext())
    valor = celda_xml.find(Q("v"))
    return valor.text if valor is not None else None


def exigir_vacio(root, ref):
    anterior = dato(celda(root, ref))
    if anterior not in (None, ""):
        raise ValueError(f"La entrada {ref} contiene datos previos: {anterior[:70]}")


def formula(root, ref, expresion):
    actual = celda(root, ref)
    for hijo in list(actual):
        actual.remove(hijo)
    actual.attrib.pop("t", None)
    ET.SubElement(actual, Q("f")).text = expresion.removeprefix("=")


def datos_ataques(root, metricas, filas, motor, notas):
    for fila_excel, pcap in filas.items():
        nota = notas[(motor, fila_excel, "Z")] or ""
        if "matriz RS1-RS9 pendiente" not in nota:
            raise ValueError(f"Cambió la nota preliminar Z{fila_excel}")
        escribir(root, f"Z{fila_excel}",
                 f"Matriz IDS {motor.capitalize()} completa; RS1–RS9 en este libro. Echap: 0 alertas en esta captura.")
        if motor == "snort" and fila_excel in range(35, 39):
            anterior = notas[(motor, fila_excel, "Y")] or ""
            if "Contenido validado" not in anterior or "matriz completa pendiente" not in anterior:
                raise ValueError(f"Cambió la validación T1660 Y{fila_excel}")
            escribir(root, f"Y{fila_excel}",
                     "Contenido validado; PCAP leído por Snort y Suricata en la matriz completa")
        for nivel, clave in enumerate(("any", "1", "2", "3", "4")):
            for numero in range(1, 10):
                m = metricas[f"RS{numero}"]["ataques"][pcap]["exactos"][clave]
                inicio = 54 + nivel * 45 + (numero - 1) * 5
                valores = (m["alertas"], texto_sids(m, True),
                           m["alertas_distintas_por_flujo"], m["numero_sids"],
                           m["flujos_alertados"])
                for desplazamiento, valor in enumerate(valores):
                    ref = f"{get_column_letter(inicio + desplazamiento)}{fila_excel}"
                    exigir_vacio(root, ref)
                    escribir(root, ref, valor)
    # El tercer campo ya existía en el libro Mobile, pero su rótulo heredado
    # no corresponde al uso numérico que hace la Tabla 2 original.
    for nivel in range(5):
        for numero in range(1, 10):
            col = get_column_letter(54 + nivel * 45 + (numero - 1) * 5 + 2)
            escribir(root, f"{col}2", "#Alertas diferentes por flujo (1 Alerta/SID por flujo)")


def datos_benignos(root, metricas):
    for nivel, clave in enumerate(("any", "1", "2", "3", "4")):
        for numero in range(1, 10):
            m = metricas[f"RS{numero}"]["benigno"][clave]
            inicio = 7 + nivel * 54 + (numero - 1) * 6
            valores = (m["alertas"], texto_sids(m, True),
                       m["alertas_distintas_por_flujo"], texto_sids(m, False),
                       m["numero_sids"], m["flujos_alertados"])
            for desplazamiento, valor in enumerate(valores):
                ref = f"{get_column_letter(inicio + desplazamiento)}3"
                exigir_vacio(root, ref)
                escribir(root, ref, valor)


def corregir_tabla_2(root):
    cambios = 0
    for fila_excel in range(3, FILA_TOPE + 1):
        for numero in range(1, 10):
            inicio_salida = 6 + (numero - 1) * 5
            inicio_entrada = 54 + (numero - 1) * 5
            for desplazamiento, entrada in enumerate((0, 2, 3, 4)):
                ref = f"{get_column_letter(inicio_salida + desplazamiento)}{fila_excel}"
                actual = celda(root, ref)
                f = actual.find(Q("f"))
                if f is None or not f.text:
                    raise ValueError(f"Falta fórmula esperada en Tabla 2: {ref}")
                nuevo_col = get_column_letter(inicio_entrada + entrada)
                hallados = 0

                def sustituir(match):
                    nonlocal hallados
                    if match.group("columna") == "AK":
                        return match.group()
                    if int(match.group("fila")) != fila_excel:
                        raise ValueError(f"Referencia inesperada en {ref}: {match.group()}")
                    hallados += 1
                    return match.group("prefijo") + match.group("absoluto") + nuevo_col + match.group("fila")

                corregida = PATRON_REFERENCIA.sub(sustituir, f.text)
                if hallados != 1:
                    raise ValueError(f"Referencias IDS inesperadas en {ref}: {hallados}")
                if corregida != f.text:
                    f.text = corregida
                    cache = actual.find(Q("v"))
                    if cache is not None:
                        actual.remove(cache)
                    cambios += 1
    return cambios


def datos_tabla_3(root, metricas, motor):
    # La sección Any sigue sus enlaces originales a (B) Legitimo.
    for numero in range(1, 10):
        col = get_column_letter(1 + numero)
        ref_benigno = get_column_letter(7 + (numero - 1) * 6 + 2)
        exigir_vacio(root, f"{col}5")
        origen = "(B) Legitimo" if motor == "snort" else "(B) Legitimo Suricata"
        formula(root, f"{col}5", f"'{origen}'!{ref_benigno}3")
        for limite, base in ((3, 15), (2, 27), (1, 39)):
            m = metricas[f"RS{numero}"]["benigno_acumulado"][str(limite)]
            for desplazamiento, valor in ((1, m["alertas"]),
                                           (2, m["alertas_distintas_por_flujo"]),
                                           (3, m["numero_sids"]),
                                           (5, m["flujos_alertados"])):
                ref = f"{col}{base + desplazamiento}"
                exigir_vacio(root, ref)
                escribir(root, ref, valor)
            for desplazamiento, expresion in ((6, f"$B${base}-{col}{base + 5}"),
                                              (7, f"{col}{base + 5}/$B${base}"),
                                              (8, f"{col}{base + 6}/$B${base}")):
                ref = f"{col}{base + desplazamiento}"
                exigir_vacio(root, ref)
                formula(root, ref, expresion)


def datos_t2_prioridad(root, metricas, filas, tecnicas, limite):
    for fila_excel, tecnica in tecnicas.items():
        pcaps = [pcap for _, pcap, tecnica_fila in filas if tecnica_fila == tecnica]
        if not pcaps:
            raise ValueError(f"Técnica sin capturas: {tecnica}")
        for numero in range(1, 10):
            medidas = [metricas[f"RS{numero}"]["ataques"][pcap]["acumulados"][str(limite)]
                       for pcap in pcaps]
            inicio = 7 + (numero - 1) * 6
            valores = (sum(x["alertas"] for x in medidas),
                       sum(x["alertas_distintas_por_flujo"] for x in medidas),
                       sum(x["numero_sids"] for x in medidas),
                       sum(x["alertas"] > 0 for x in medidas) / len(medidas),
                       None,
                       sum(x["flujos_alertados"] for x in medidas))
            for desplazamiento, valor in enumerate(valores):
                col = get_column_letter(inicio + desplazamiento)
                ref = f"{col}{fila_excel}"
                exigir_vacio(root, ref)
                if desplazamiento == 4:
                    deteccion = get_column_letter(inicio + 3)
                    formula(root, ref, f"$E{fila_excel}*${deteccion}{fila_excel}")
                else:
                    escribir(root, ref, valor)


def volcar(entrada, salida, informe, mapa):
    if entrada.resolve() == salida.resolve():
        raise ValueError("La entrada y salida deben ser distintas")
    datos = json.loads(informe.read_text(encoding="utf-8"))
    with mapa.open(encoding="utf-8-sig", newline="") as f:
        mapa_filas = [(int(r["fila_excel"]), Path(r["pcap"]).stem, r["tecnica"])
                      for r in csv.DictReader(f)]
    filas = {fila: pcap for fila, pcap, _ in mapa_filas}
    if len(filas) != 36 or set(filas) != set(range(3, 39)):
        raise ValueError("Cambió el mapa de 36 filas Mobile")
    libro_lectura = load_workbook(entrada, read_only=True, data_only=True)
    if "(A) Ataques Suricata" not in libro_lectura.sheetnames:
        libro_lectura.close()
        raise ValueError(
            "Este importador requiere el libro histórico sin resultados y con "
            "pestañas Suricata separadas; el libro integrado actual no se puede sobrescribir"
        )
    notas = {(motor, fila, col): libro_lectura[f"(A) Ataques{sufijo}"][f"{col}{fila}"].value
             for motor, sufijo in (("snort", ""), ("suricata", " Suricata"))
             for fila in filas for col in ("Y", "Z")}
    nombres_t2 = {"snort": {3: "T2 (At) S<=3, FG>=2", 2: "T2 (At) S<=2, FG>=3", 1: "T2 (At) S<=1, FG>=4"},
                  "suricata": {3: "Suricata T2 P3 FG2", 2: "Suricata T2 P2 FG3", 1: "Suricata T2 P1 FG4"}}
    tecnicas_t2 = {}
    for motor, niveles in nombres_t2.items():
        for limite, nombre in niveles.items():
            tecnicas = {fila: libro_lectura[nombre][f"B{fila}"].value for fila in range(3, 11)}
            if set(tecnicas.values()) != {x[2] for x in mapa_filas}:
                raise ValueError(f"Las técnicas de {nombre} no coinciden con el mapa")
            tecnicas_t2[(motor, limite)] = tecnicas
    libro_lectura.close()
    with zipfile.ZipFile(entrada) as z:
        rutas = rutas_hojas(z)
        modificadas = {}
        detalles = {}
        for motor, sufijo in (("snort", ""), ("suricata", " Suricata")):
            metricas = datos["motores"][motor]
            nombres = ((f"(A) Ataques{sufijo}", datos_ataques, (metricas, filas, motor, notas)),
                       (f"(B) Legitimo{sufijo}", datos_benignos, (metricas,)))
            for nombre, funcion, argumentos in nombres:
                root = hoja(z, rutas[nombre])
                funcion(root, *argumentos)
                modificadas[rutas[nombre]] = serializar_hoja(root)
            nombre = "Tabla 2 - Ataques detec (Imple)" if motor == "snort" else "Tabla 2 - Suricata"
            root = hoja(z, rutas[nombre])
            detalles[motor] = {"formulas_tabla_2_corregidas": corregir_tabla_2(root)}
            modificadas[rutas[nombre]] = serializar_hoja(root)
            nombre = "Tabla 3 (Legítimo)" if motor == "snort" else "Tabla 3 - Suricata"
            root = hoja(z, rutas[nombre])
            datos_tabla_3(root, metricas, motor)
            modificadas[rutas[nombre]] = serializar_hoja(root)
            for limite, nombre in nombres_t2[motor].items():
                root = hoja(z, rutas[nombre])
                datos_t2_prioridad(root, metricas, mapa_filas, tecnicas_t2[(motor, limite)], limite)
                modificadas[rutas[nombre]] = serializar_hoja(root)
        # El libro original ya establece forceFullCalc=1. Se conserva su XML
        # byte a byte, incluidos los prefijos de compatibilidad de Excel.
        salida.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(salida, "w") as destino:
            for item in z.infolist():
                destino.writestr(item, modificadas.get(item.filename, z.read(item.filename)))
    return {"hojas": sorted(rutas[k] for k in rutas if rutas[k] in modificadas),
            "formulas_corregidas": detalles,
            "partes_modificadas": sorted(modificadas)}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for nombre in ("entrada", "salida", "informe", "mapa"):
        p.add_argument("--" + nombre, type=Path, required=True)
    args = p.parse_args()
    print(json.dumps(volcar(args.entrada, args.salida, args.informe, args.mapa), ensure_ascii=False))


if __name__ == "__main__":
    main()
