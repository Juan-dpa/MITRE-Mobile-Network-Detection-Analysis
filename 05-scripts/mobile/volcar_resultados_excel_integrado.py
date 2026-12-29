"""Vuelca una corrida IDS auditada en una COPIA del Excel Mobile integrado.

Actualiza las entradas (A)/(B), Tabla 3 y los datos observados de T2. Las
fórmulas T4 se recalculan al abrir el libro. T5 sigue pendiente de la poda.
El libro de origen y los logs nunca se modifican.
"""

import argparse
import csv
import hashlib
import json
import re
import zipfile
from collections import defaultdict
from pathlib import Path
from xml.etree import ElementTree as ET

from actualizar_excel_mobile import Q, celda, escribir, hoja, rutas_hojas, serializar_hoja


MOTORES = {"snort": (54, 7, 2), "suricata": (279, 277, 11)}
T2 = {4: "T2 (At) S<=4, FG>=1", 3: "T2 (At) S<=3, FG>=2",
      2: "T2 (At) S<=2, FG>=3", 1: "T2 (At) S<=1, FG>=4"}


def letra(numero):
    letras = ""
    while numero:
        numero, resto = divmod(numero - 1, 26)
        letras = chr(65 + resto) + letras
    return letras


def columna(referencia):
    letras = re.match(r"[A-Z]+", referencia).group()
    numero = 0
    for letra_ in letras:
        numero = numero * 26 + ord(letra_) - 64
    return numero


def texto_celda(root, ref, cadenas):
    c = celda(root, ref)
    v = c.find(Q("v"))
    if c.attrib.get("t") == "s" and v is not None:
        return cadenas[int(v.text)]
    inline = c.find(Q("is"))
    if inline is not None:
        return "".join(t.text or "" for t in inline.iter(Q("t")))
    return v.text if v is not None else None


def cadenas_compartidas(z):
    if "xl/sharedStrings.xml" not in z.namelist():
        return []
    root = ET.fromstring(z.read("xl/sharedStrings.xml"))
    return ["".join(t.text or "" for t in si.iter(Q("t"))) for si in root.findall(Q("si"))]


def formula(root, ref, expresion):
    c = celda(root, ref)
    for hijo in list(c):
        c.remove(hijo)
    c.attrib.pop("t", None)
    ET.SubElement(c, Q("f")).text = expresion.removeprefix("=")


def texto_firmas(medidas):
    return ", ".join(f"{identificador} ({cantidad})" for identificador, cantidad in medidas["sids"]) or "—"


def leer_mapa(ruta):
    with ruta.open(encoding="utf-8-sig", newline="") as archivo:
        filas = list(csv.DictReader(archivo))
    if len(filas) != 33 or len({int(f["fila_excel"]) for f in filas}) != 33:
        raise ValueError("El mapa Mobile debe tener 33 filas académicas distintas")
    if len({Path(f["pcap"]).stem for f in filas}) != 33:
        raise ValueError("El mapa contiene PCAP duplicados")
    return filas


def validar_fuentes(informe, inventario, mapa):
    fuente = informe["fuente"]
    for clave, ruta in (("inventario_sha256", inventario), ("mapa_sha256", mapa)):
        if hashlib.sha256(ruta.read_bytes()).hexdigest() != fuente[clave]:
            raise ValueError(f"El {ruta.name} cambió desde que se prepararon las métricas")


def validar_plantilla(z, rutas, cadenas, motores, mapa):
    requeridas = {"(A) Ataques", "(B) Legitimo", "Tabla 3 (Legítimo)", *T2.values()}
    if not requeridas <= rutas.keys():
        raise ValueError(f"Faltan hojas del libro integrado: {sorted(requeridas - rutas.keys())}")
    ataques = hoja(z, rutas["(A) Ataques"])
    benignos = hoja(z, rutas["(B) Legitimo"])
    for motor in motores:
        inicio_a, inicio_b, _ = MOTORES[motor]
        cabecera = texto_celda(ataques, f"{letra(inicio_a)}1", cadenas) or ""
        if not cabecera.lower().startswith(f"{motor} rs1"):
            raise ValueError(f"Bloque {motor} de (A) no coincide con la plantilla: {cabecera!r}")
        if texto_celda(benignos, f"{letra(inicio_b)}2", cadenas) != "#Alertas":
            raise ValueError(f"Bloque {motor} de (B) no coincide con la plantilla")
    for fila in mapa:
        r = int(fila["fila_excel"])
        esperado = Path(fila["pcap"]).name
        publicado = texto_celda(ataques, f"N{r}", cadenas) or ""
        if Path(publicado.replace("\\", "/")).name != esperado:
            raise ValueError(f"PCAP de (A) fila {r} distinto del mapa: {publicado!r} != {esperado!r}")


def escribir_entradas(ataques, benignos, informe, mapa, motor):
    inicio_a, inicio_b, _ = MOTORES[motor]
    for fila in mapa:
        r = int(fila["fila_excel"])
        pcap = Path(fila["pcap"]).stem
        for nivel, clave in enumerate(("any", "1", "2", "3", "4")):
            for numero in range(1, 10):
                m = informe[f"RS{numero}"]["ataques"][pcap]["exactos"][clave]
                inicio = inicio_a + nivel * 45 + (numero - 1) * 5
                valores = (m["alertas"], texto_firmas(m), m["alertas_distintas_por_flujo"],
                           m["numero_sids"], m["flujos_alertados"])
                for desplazamiento, valor in enumerate(valores):
                    escribir(ataques, f"{letra(inicio + desplazamiento)}{r}", valor)
    for nivel, clave in enumerate(("any", "1", "2", "3", "4")):
        for numero in range(1, 10):
            m = informe[f"RS{numero}"]["benigno"][clave]
            inicio = inicio_b + nivel * 54 + (numero - 1) * 6
            valores = (m["alertas"], texto_firmas(m), m["alertas_distintas_por_flujo"],
                       ", ".join(x[0] for x in m["sids"]) or "—", m["numero_sids"],
                       m["flujos_alertados"])
            for desplazamiento, valor in enumerate(valores):
                escribir(benignos, f"{letra(inicio + desplazamiento)}3", valor)


def escribir_tabla3(root, informe, motor, total_flujos):
    _, _, inicio = MOTORES[motor]
    for numero in range(1, 10):
        col = letra(inicio + numero - 1)
        for limite, base in ((3, 15), (2, 27), (1, 39)):
            m = informe[f"RS{numero}"]["benigno_acumulado"][str(limite)]
            for desplazamiento, valor in ((1, m["alertas"]), (2, m["alertas_distintas_por_flujo"]),
                                           (3, m["numero_sids"]), (5, m["flujos_alertados"])):
                escribir(root, f"{col}{base + desplazamiento}", valor)
            escribir(root, f"{col}{base + 6}", total_flujos - m["flujos_alertados"])
            escribir(root, f"{col}{base + 7}", m["flujos_alertados"] / total_flujos)
            escribir(root, f"{col}{base + 8}", 1 - m["flujos_alertados"] / total_flujos)


def inicio_grupos_t2(root, cadenas, motor):
    for c in root.findall(f"{Q('sheetData')}/{Q('row')}[@r='1']/{Q('c')}"):
        valor = texto_celda(root, c.attrib["r"], cadenas) or ""
        if valor.lower().startswith(f"{motor} rs1"):
            return columna(c.attrib["r"])
    raise ValueError(f"No se encontró el bloque T2 de {motor}")


def escribir_t2(root, informe, mapa, ataques, cadenas, motor, limite):
    agrupadas = defaultdict(list)
    for fila in mapa:
        r = int(fila["fila_excel"])
        numero = texto_celda(ataques, f"E{r}", cadenas)
        if not numero or not str(numero).isdigit():
            raise ValueError(f"Número de técnica ausente en (A) fila {r}")
        agrupadas[int(numero)].append(Path(fila["pcap"]).stem)
    if set(agrupadas) != set(range(1, 9)):
        raise ValueError(f"Las técnicas Mobile no son 1–8: {sorted(agrupadas)}")
    inicio_motor = inicio_grupos_t2(root, cadenas, motor)
    for numero_rs in range(1, 10):
        col = letra(inicio_motor + (numero_rs - 1) * 6 + 2)
        escribir(root, f"{col}2", "#GID:SID distintos")
        identificadores = set()
        for fila in mapa:
            pcap = Path(fila["pcap"]).stem
            medidas = informe[f"RS{numero_rs}"]["ataques"][pcap]["acumulados"][str(limite)]
            identificadores.update(sid for sid, _ in medidas["sids"])
        escribir(root, f"{col}28", len(identificadores))
    for numero_tecnica, pcaps in agrupadas.items():
        r = 2 + numero_tecnica
        indice = celda(root, f"A{r}")
        if numero_tecnica == 1:
            correcto = texto_celda(root, f"A{r}", cadenas) == "1"
        else:
            f = indice.find(Q("f"))
            correcto = f is not None and f.text == f"A{r - 1}+1"
        if not correcto:
            raise ValueError(f"Fila T2 {r} no corresponde a la técnica {numero_tecnica}")
        for numero_rs in range(1, 10):
            medidas = [informe[f"RS{numero_rs}"]["ataques"][p]["acumulados"][str(limite)]
                       for p in pcaps]
            base = inicio_motor + (numero_rs - 1) * 6
            valores = (sum(m["alertas"] for m in medidas),
                       sum(m["alertas_distintas_por_flujo"] for m in medidas),
                       len({sid for m in medidas for sid, _ in m["sids"]}),
                       sum(m["alertas"] > 0 for m in medidas) / len(medidas),
                       None)  # No atribuir flujos alertados a la técnica sin cruzar el marcado.
            for desplazamiento, valor in enumerate(valores):
                escribir(root, f"{letra(base + desplazamiento)}{r}", valor)
            # La verdad terreno de flujos de ataque procede de (A), no del IDS.
            formula(root, f"{letra(base + 5)}{r}",
                    f"SUMIF('(A) Ataques'!$E$3:$E$35,$A{r},'(A) Ataques'!$AU$3:$AU$35)")


def escribir_controles_niveles(rutas, cambios, cadenas, tabla3):
    """Deja controles visibles sin sumar firmas o flujos que pueden repetirse."""
    for limite, nombre in T2.items():
        ruta = rutas[nombre]
        root = ET.fromstring(cambios[ruta])
        escribir(root, "A29", "Control: suma de alertas por técnica")
        escribir(root, "A30", "Control: nivel frente al anterior")
        anterior = T2.get(limite + 1)
        for motor in MOTORES:
            inicio = inicio_grupos_t2(root, cadenas, motor)
            for rs in range(9):
                col = letra(inicio + rs * 6)
                formula(root, f"{col}29",
                        f'IF(COUNT({col}3:{col}10)=0,"",IF(SUM({col}3:{col}10)={col}28,"OK","REVISAR"))')
                if anterior:
                    previo = f"'{anterior}'!{col}28"
                    formula(root, f"{col}30",
                            f'IF(OR(COUNT({col}3:{col}10)=0,NOT(ISNUMBER({previo}))),"",'
                            f'IF({col}28<={previo},"OK","REVISAR"))')
                else:
                    fuente = letra(MOTORES[motor][0] + rs * 5)
                    total = f"SUM('(A) Ataques'!{fuente}$3:{fuente}$35)"
                    formula(root, f"{col}30",
                            f'IF(COUNT({col}3:{col}10)=0,"",IF({col}28={total},"OK","REVISAR"))')
        cambios[ruta] = serializar_hoja(root)
    for fila, base in ((60, 3), (61, 15), (62, 27), (63, 39)):
        escribir(tabla3, f"A{fila}", f"Control flujos FP + TN = total (nivel {4 - (base - 3) // 12})")
        for indice in range(2, 20):
            col = letra(indice)
            total, fp, tn = (f"{col}{base + d}" for d in (0, 5, 6))
            formula(tabla3, f"{col}{fila}",
                    f'IF(COUNT({total},{fp},{tn})<3,"",IF({fp}+{tn}={total},"OK","REVISAR"))')
    for fila, estricto, amplio in ((64, 15, 3), (65, 27, 15), (66, 39, 27)):
        escribir(tabla3, f"A{fila}", "Control: nivel estricto <= anterior")
        for indice in range(2, 20):
            col = letra(indice)
            nuevos = (f"{col}{estricto + d}" for d in (1, 5))
            viejos = (f"{col}{amplio + d}" for d in (1, 5))
            a, b = nuevos
            c, d = viejos
            formula(tabla3, f"{col}{fila}",
                    f'IF(COUNT({a},{b},{c},{d})<4,"",IF(AND({a}<={c},{b}<={d}),"OK","REVISAR"))')


def limitar_criterios_cortafuegos(rutas, cambios, tabla3):
    """Excluye FG IPS solo y PA IPS+App de las tablas publicables."""
    for nivel in range(1, 6):
        encabezado = 2 + (nivel - 1) * 12
        for col, motivo in (("T", "FG IPS solo"), ("W", "PA IPS o aplicación")):
            escribir(tabla3, f"{col}{encabezado}", f"Fuera del estudio: {motivo}")
            for fila in range(encabezado + 1, encabezado + 10):
                escribir(tabla3, f"{col}{fila}", None)
        escribir(tabla3, f"U{encabezado}", f"FG IPS o aplicación (nivel {nivel})")
        escribir(tabla3, f"V{encabezado}", f"PA IPS solo (nivel {nivel})")
    for nombre in rutas:
        if nombre.startswith("T2 (At)"):
            root = ET.fromstring(cambios[rutas[nombre]]) if rutas[nombre] in cambios else None
            if root is None:
                continue
            umbral = int(re.search(r"FG>=(\d)", nombre).group(1))
            fg_elegido, pa_elegido = (("BE", "BK") if umbral == 5 else ("DP", "DV"))
            escribir(root, f"{fg_elegido}1", f"FG [IPS severity >={umbral}] || [App apprisk >={umbral}]")
            escribir(root, f"{pa_elegido}1", f"PA [IPS severity_number >={umbral}]")
            grupos = (("AZ", "BD", "BP", "BU"),) if nombre == "T2 (At) FG>=5" else (("DK", "DO", "EA", "EF"),)
            for fg_ini, fg_fin, pa_ini, pa_fin in grupos:
                for inicio, fin, titulo in ((fg_ini, fg_fin, "FG IPS solo"),
                                           (pa_ini, pa_fin, "PA IPS o aplicación")):
                    for indice in range(columna(inicio), columna(fin) + 1):
                        col = letra(indice)
                        for fila in range(2, 29):
                            escribir(root, f"{col}{fila}", None)
                    escribir(root, f"{inicio}1", f"Fuera del estudio: {titulo}")
            cambios[rutas[nombre]] = serializar_hoja(root)
        elif nombre.startswith(("T4 (Rend)", "T5 (Pru)")):
            root = ET.fromstring(cambios[rutas[nombre]]) if rutas[nombre] in cambios else None
            if root is None:
                continue
            nivel5 = "FG>=5" in nombre
            umbral = int(re.search(r"FG>=(\d)", nombre).group(1))
            columnas = ("K", "N") if nivel5 else ("T", "W")
            cabecera = 3 if nombre.startswith("T5") else 2
            fg_elegido, pa_elegido = (("L", "M") if nivel5 else ("U", "V"))
            escribir(root, f"{fg_elegido}{cabecera}",
                    f"FG [IPS severity >={umbral}] || [App apprisk >={umbral}]")
            escribir(root, f"{pa_elegido}{cabecera}", f"PA [IPS severity_number >={umbral}]")
            filas = range(4, 62) if nombre.startswith("T5") else (*range(3, 27), *range(28, 33))
            for col, motivo in zip(columnas, ("FG IPS solo", "PA IPS o aplicación")):
                escribir(root, f"{col}{cabecera}", f"Fuera del estudio: {motivo}")
                for fila in filas:
                    escribir(root, f"{col}{fila}", None)
            cambios[rutas[nombre]] = serializar_hoja(root)


def limpiar_estimaciones_flujo(origen, rutas, cadenas, cambios):
    """Retira TPR, precisión y F1 basados en flujos sin atribución al ataque."""
    def ocultar_columnas(root, indices):
        cols = root.find(Q("cols"))
        if cols is None:
            raise ValueError("La hoja T2 no define anchuras de columnas")
        for anterior in list(cols):
            minimo, maximo = int(anterior.attrib["min"]), int(anterior.attrib["max"])
            afectadas = sorted(i for i in indices if minimo <= i <= maximo)
            if not afectadas:
                continue
            posicion = list(cols).index(anterior)
            limites = sorted({minimo, maximo + 1, *afectadas, *(i + 1 for i in afectadas)})
            cols.remove(anterior)
            for i, (inicio, fin) in enumerate(zip(limites, limites[1:])):
                atributos = dict(anterior.attrib)
                atributos.update(min=str(inicio), max=str(fin - 1))
                if inicio in indices:
                    atributos["hidden"] = "1"
                cols.insert(posicion + i, ET.Element(Q("col"), atributos))

    def ocultar_fila(root, fila):
        row = root.find(f"{Q('sheetData')}/{Q('row')}[@r='{fila}']")
        if row is None:
            raise ValueError(f"Falta la fila {fila} en una hoja derivada")
        row.attrib["hidden"] = "1"

    for limite, nombre in T2.items():
        ruta = rutas[nombre]
        root = ET.fromstring(cambios[ruta])
        ocultas = set()
        for motor in ("snort", "suricata"):
            inicio = inicio_grupos_t2(root, cadenas, motor)
            for rs in range(9):
                indice = inicio + rs * 6 + 4
                ocultas.add(indice)
                col = letra(indice)
                for fila in range(2, 29):
                    escribir(root, f"{col}{fila}", None)
        ocultar_columnas(root, ocultas)
        cambios[ruta] = serializar_hoja(root)
    for nombre in (n for n in rutas if n.startswith("T4 (Rend)")):
        root = hoja(origen, rutas[nombre])
        for fila in (6, 8, 15, 21, 22, 23, 24):
            escribir(root, f"A{fila}", None)
            for col in range(2, 24):
                escribir(root, f"{letra(col)}{fila}", None)
            ocultar_fila(root, fila)
        cambios[rutas[nombre]] = serializar_hoja(root)
    for nombre in (n for n in rutas if n.startswith("T5 (Pru)")):
        root = hoja(origen, rutas[nombre])
        for fila in (16, 36, 54):
            escribir(root, f"A{fila}", None)
            for col in range(2, 24):
                escribir(root, f"{letra(col)}{fila}", None)
            ocultar_fila(root, fila)
        cambios[rutas[nombre]] = serializar_hoja(root)


def normalizar_fttar(rutas, cambios):
    """Elimina el cociente bruto y enlaza T5 solo con el FTTAR correlado."""
    etiqueta = "FTTAR (alertas correladas FP / TP)"
    for nombre in (n for n in rutas if n.startswith("T4 (Rend)")):
        ruta = rutas[nombre]
        root = ET.fromstring(cambios[ruta])
        for col in range(1, 24):
            escribir(root, f"{letra(col)}25", None)
        fila = root.find(f"{Q('sheetData')}/{Q('row')}[@r='25']")
        fila.attrib["hidden"] = "1"
        escribir(root, "A26", etiqueta)
        escribir(root, "A40", "FTTAR (False-to-True Alert Ratio):")
        escribir(root, "E40", "FTTAR =")
        escribir(root, "C42", "(salvo FPR y FTTAR, que interesan próximos a 0)")
        cambios[ruta] = serializar_hoja(root)
    for nombre in (n for n in rutas if n.startswith("T5 (Pru)")):
        ruta = rutas[nombre]
        root = ET.fromstring(cambios[ruta])
        t4 = nombre.replace("T5 (Pru)", "T4 (Rend)").replace(",FG", ", FG")
        if t4 not in rutas:
            raise ValueError(f"No se encontró T4 para {nombre}")
        for fila in (12, 26, 41, 53):
            escribir(root, f"A{fila}", etiqueta)
        for fila in (13, 25, 34, 52, 61):
            for col in range(1, 24):
                escribir(root, f"{letra(col)}{fila}", None)
            row = root.find(f"{Q('sheetData')}/{Q('row')}[@r='{fila}']")
            row.attrib["hidden"] = "1"
        for col in range(2, 24):
            escribir(root, f"{letra(col)}51", None)
        escribir(root, "A51", "#Alertas FP (Different/Flow)")
        for fila in (12, 41):
            for col in range(2, 24):
                ref = f"{letra(col)}{fila}"
                cel = celda(root, ref)
                if cel.find(Q("f")) is not None:
                    origen_ref = f"'{t4}'!{letra(col)}26"
                    formula(root, ref, f'IF(ISNUMBER({origen_ref}),{origen_ref},"")')
        cambios[ruta] = serializar_hoja(root)


def limpiar_motor_ajeno(origen, rutas, cadenas, cambios, ataques, benignos, tabla3, motor):
    """Elimina del libro nuevo las cifras históricas del motor no ejecutado."""
    inicio_a, inicio_b, inicio_t3 = MOTORES[motor]
    for r in range(3, 36):
        for col in range(inicio_a, inicio_a + 225):
            escribir(ataques, f"{letra(col)}{r}", None)
    for col in range(inicio_b, inicio_b + 270):
        escribir(benignos, f"{letra(col)}3", None)
    for base in (3, 15, 27, 39):
        for r in range(base + 1, base + 9):
            for col in range(inicio_t3, inicio_t3 + 9):
                escribir(tabla3, f"{letra(col)}{r}", None)
    for nombre in T2.values():
        ruta = rutas[nombre]
        root = ET.fromstring(cambios[ruta]) if ruta in cambios else hoja(origen, ruta)
        inicio = inicio_grupos_t2(root, cadenas, motor)
        for r in (*range(3, 11), 28):
            for col in range(inicio, inicio + 54):
                escribir(root, f"{letra(col)}{r}", None)
        cambios[ruta] = serializar_hoja(root)
    for prefijo in ("T4 (Rend)", "T5 (Pru)"):
        for nombre in (n for n in rutas if n.startswith(prefijo)):
            ruta = rutas[nombre]
            root = ET.fromstring(cambios[ruta]) if ruta in cambios else hoja(origen, ruta)
            inicio = inicio_t3
            tope = 61 if prefijo.startswith("T5") else 32
            for r in range(4, tope + 1):
                for col in range(inicio, inicio + 9):
                    escribir(root, f"{letra(col)}{r}", None)
            cambios[ruta] = serializar_hoja(root)
    if "Resumen IDS" in rutas:
        root = hoja(origen, rutas["Resumen IDS"])
        otros = ("D", "F", "H", "J", "L") if motor == "suricata" else ("C", "E", "G", "I", "K")
        for r in range(12, 65):
            if texto_celda(root, f"A{r}", cadenas) == "RS1":
                for fila in range(r, r + 9):
                    for col in otros:
                        escribir(root, f"{col}{fila}", None)
        actualizado = "Snort" if motor == "suricata" else "Suricata"
        escribir(root, "A1", f"Resultados IDS Mobile · {actualizado} actualizado")
        escribir(root, "A5", "Detección observada = PCAP de ataque con alertas / 33. FPR = flujos benignos alertados / total de flujos benignos.")
        escribir(root, "A8", f"Copia de trabajo: {actualizado} actualizado; {motor.capitalize()} excluido de esta corrida")
        cambios[rutas["Resumen IDS"]] = serializar_hoja(root)


def volcar(entrada, salida, informe_path, mapa_path, inventario_path):
    if entrada.resolve() == salida.resolve():
        raise ValueError("El libro de entrada no se puede sobrescribir")
    informe = json.loads(informe_path.read_text(encoding="utf-8"))
    validar_fuentes(informe, inventario_path, mapa_path)
    mapa = leer_mapa(mapa_path)
    motores = tuple(informe["motores"])
    if not motores or any(m not in MOTORES for m in motores):
        raise ValueError(f"Motores no reconocidos: {motores}")
    total_flujos = int(informe["fuente"]["flujos_benignos"])
    if total_flujos <= 0:
        raise ValueError("Denominador benigno inválido")
    with zipfile.ZipFile(entrada) as origen:
        if origen.testzip() is not None:
            raise ValueError("El Excel de entrada tiene una parte ZIP dañada")
        rutas = rutas_hojas(origen)
        cadenas = cadenas_compartidas(origen)
        validar_plantilla(origen, rutas, cadenas, motores, mapa)
        cambios = {}
        ataques = hoja(origen, rutas["(A) Ataques"])
        benignos = hoja(origen, rutas["(B) Legitimo"])
        tabla3 = hoja(origen, rutas["Tabla 3 (Legítimo)"])
        for motor in motores:
            medidas = informe["motores"][motor]
            escribir_entradas(ataques, benignos, medidas, mapa, motor)
            escribir_tabla3(tabla3, medidas, motor, total_flujos)
            for limite, nombre in T2.items():
                t2 = hoja(origen, rutas[nombre])
                escribir_t2(t2, medidas, mapa, ataques, cadenas, motor, limite)
                cambios[rutas[nombre]] = serializar_hoja(t2)
        limpiar_estimaciones_flujo(origen, rutas, cadenas, cambios)
        normalizar_fttar(rutas, cambios)
        if len(motores) == 1:
            ausente = ({"snort", "suricata"} - set(motores)).pop()
            limpiar_motor_ajeno(origen, rutas, cadenas, cambios, ataques, benignos, tabla3, ausente)
        escribir_controles_niveles(rutas, cambios, cadenas, tabla3)
        limitar_criterios_cortafuegos(rutas, cambios, tabla3)
        for nombre, root in (("(A) Ataques", ataques), ("(B) Legitimo", benignos),
                             ("Tabla 3 (Legítimo)", tabla3)):
            cambios[rutas[nombre]] = serializar_hoja(root)
        salida.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(salida, "w") as destino:
            for item in origen.infolist():
                destino.writestr(item, cambios.get(item.filename, origen.read(item.filename)))
    with zipfile.ZipFile(salida) as comprobacion:
        if comprobacion.testzip() is not None:
            raise ValueError("Falló la escritura del Excel")
        for ruta in cambios:
            ET.fromstring(comprobacion.read(ruta))
    return {"motores_actualizados": motores, "hojas_modificadas": len(cambios),
            "t5": "pendiente de podas Mobile", "excel": str(salida)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for nombre in ("entrada", "salida", "informe", "mapa", "inventario"):
        parser.add_argument("--" + nombre, type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(volcar(args.entrada, args.salida, args.informe, args.mapa, args.inventario),
                     ensure_ascii=False))


if __name__ == "__main__":
    main()
