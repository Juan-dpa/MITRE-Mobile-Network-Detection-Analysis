"""Actualiza solo las tres hojas de entrada del Excel Mobile existente.

La escritura modifica tres XML internos del XLSX. Los demás XML, gráficos,
fórmulas y estilos permanecen byte a byte iguales dentro del paquete.
"""

import argparse
import copy
import csv
import io
import json
import re
import zipfile
from datetime import datetime
from pathlib import Path
from xml.etree import ElementTree as ET

StreamET = ET

NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PKG_REL = "http://schemas.openxmlformats.org/package/2006/relationships"
Q = lambda name: f"{{{NS}}}{name}"
DECLARACIONES_COMPATIBILIDAD = (
    b' xmlns:x14ac="http://schemas.microsoft.com/office/spreadsheetml/2009/9/ac"'
    b' xmlns:xr="http://schemas.microsoft.com/office/spreadsheetml/2014/revision"'
    b' xmlns:xr2="http://schemas.microsoft.com/office/spreadsheetml/2015/revision2"'
    b' xmlns:xr3="http://schemas.microsoft.com/office/spreadsheetml/2016/revision3"'
)


def serializar_hoja(root):
    """Conserva los prefijos citados por mc:Ignorable al serializar la hoja."""
    xml = ET.tostring(root, encoding="utf-8", xml_declaration=True)
    if b'Ignorable="x14ac xr xr2 xr3"' in xml and b'xmlns:x14ac=' not in xml:
        xml = xml.replace(b"<ns0:worksheet ",
                          b"<ns0:worksheet" + DECLARACIONES_COMPATIBILIDAD + b" ", 1)
    return xml


def rutas_hojas(z):
    libro = ET.fromstring(z.read("xl/workbook.xml"))
    relaciones = ET.fromstring(z.read("xl/_rels/workbook.xml.rels"))
    destinos = {r.attrib["Id"]: r.attrib["Target"] for r in relaciones.findall(f"{{{PKG_REL}}}Relationship")}
    return {
        s.attrib["name"]: "xl/" + destinos[s.attrib[f"{{{REL}}}id"]].lstrip("/").removeprefix("xl/")
        for s in libro.find(Q("sheets"))
    }


def hoja(z, ruta):
    return ET.fromstring(z.read(ruta))


def fila(root, numero):
    data = root.find(Q("sheetData"))
    for item in data.findall(Q("row")):
        if int(item.attrib["r"]) == numero:
            return item
    item = ET.Element(Q("row"), {"r": str(numero)})
    posicion = next((i for i, r in enumerate(data) if int(r.attrib["r"]) > numero), len(data))
    data.insert(posicion, item)
    return item


def celda(root, referencia):
    match = re.fullmatch(r"([A-Z]+)(\d+)", referencia)
    row = fila(root, int(match.group(2)))
    for c in row.findall(Q("c")):
        if c.attrib.get("r") == referencia:
            return c
    c = ET.Element(Q("c"), {"r": referencia})
    indice = lambda ref: sum((ord(x) - 64) * 26 ** i for i, x in enumerate(ref[::-1]))
    pos = next((i for i, other in enumerate(row) if other.tag == Q("c") and indice(re.match(r"[A-Z]+", other.attrib["r"]).group()) > indice(match.group(1))), len(row))
    row.insert(pos, c)
    return c


def escribir(root, referencia, valor):
    c = celda(root, referencia)
    for hijo in list(c):
        c.remove(hijo)
    c.attrib.pop("t", None)
    if valor is None:
        return
    if isinstance(valor, (int, float)):
        ET.SubElement(c, Q("v")).text = str(valor)
    else:
        c.attrib["t"] = "inlineStr"
        inline = ET.SubElement(c, Q("is"))
        t = ET.SubElement(inline, Q("t"))
        t.text = str(valor)
        if str(valor).strip() != str(valor):
            t.attrib["{http://www.w3.org/XML/1998/namespace}space"] = "preserve"


def clonar_fila(root, origen, destino):
    data = root.find(Q("sheetData"))
    copia = copy.deepcopy(fila(root, origen))
    copia.attrib["r"] = str(destino)
    for c in copia.findall(Q("c")):
        c.attrib["r"] = re.sub(r"\d+$", str(destino), c.attrib["r"])
    pos = next((i for i, r in enumerate(data) if int(r.attrib["r"]) > destino), len(data))
    data.insert(pos, copia)


def datos_mobile(fuente):
    from openpyxl import load_workbook
    wb = load_workbook(fuente, read_only=True, data_only=True)
    tecnicas = {row[1]: row for row in wb["Techniques"].iter_rows(min_row=3, values_only=True) if row[1]}
    subtecnicas = {row[1]: row for row in wb["Subtechniques"].iter_rows(min_row=3, values_only=True) if row[1]}
    ids = ["T1660", "T1407", "T1604", "T1430", "T1428", "T1638", "T1509", "T1481",
           "T1430.002", "T1481.001", "T1481.002", "T1481.003"]
    salida = []
    for id_ in ids:
        if id_ in tecnicas:
            r = tecnicas[id_]
            salida.append((id_, r[2], r[3], r[4], r[5], r[9], r[10]))
        else:
            r = subtecnicas[id_]
            padre = tecnicas[r[3]]
            salida.append((id_, r[2], padre[3], padre[4], 0, r[8], r[9]))
    wb.close()
    return salida


def actualizar(entrada, salida, fuente_mitre, inventario, denominador, reglas):
    from openpyxl import load_workbook
    from openpyxl.utils.datetime import to_excel
    if entrada.resolve() == salida.resolve():
        raise ValueError("La entrada y la salida deben ser archivos distintos")
    libro_entrada = load_workbook(entrada, read_only=True, data_only=False)
    if "SURICATA" in str(libro_entrada["Rulesets"]["A33"].value or ""):
        libro_entrada.close()
        raise ValueError("El libro ya está adaptado; usar una copia original para regenerarlo")
    descripcion_previa = libro_entrada["(B) Legitimo"]["B3"].value or ""
    fuente_previa = libro_entrada["(B) Legitimo"]["A6"].value or ""
    libro_entrada.close()
    descripcion_mobile = (descripcion_previa if "aplicaciones Android" in descripcion_previa
                          else "ITC-Net-MingledApp: tráfico de aplicaciones móviles de Iraq, Tehran 1, Tehran 2 y Qom.")
    fuente_mobile = (fuente_previa if "sciencedirect.com" in fuente_previa
                     else "FUENTE: ITC-Net-MingledApp, capturas de tráfico benigno de aplicaciones móviles")
    with inventario.open(encoding="utf-8-sig", newline="") as f:
        pcaps = list(csv.DictReader(f))
    benignos = [x for x in pcaps if x["tipo"] == "benigno"]
    volumen = json.loads(denominador.read_text(encoding="utf-8"))
    flujos = int(volumen["flujos_benignos"])
    if len(benignos) != int(volumen["pcaps_benignos"]) or flujos <= 0:
        raise ValueError("Cambió el inventario benigno: recalcular y revisar antes de editar el Excel")
    bytes_benignos = sum(int(x["bytes"]) for x in benignos)
    if len(datos_mobile(fuente_mitre)) != 12:
        raise ValueError("Falta alguna técnica Mobile en la fuente MITRE")
    with zipfile.ZipFile(entrada) as z:
        rutas = rutas_hojas(z)
        modificadas = {}
        rs = hoja(z, rutas["Rulesets"])
        fecha = to_excel(datetime.fromisoformat(json.loads(reglas.read_text(encoding="utf-8"))["fecha_descarga"]))
        filas_snort = [
            (6, "Talos Registered\n(por defecto)", "Paquete nativo completo: reglas de texto, SO y preprocesador. Validado con Snort 2.9.20; repetir en VM final.", "registered-full.rules", 16042, "Snort 2.9.20"),
            (7, "ET Open\n(por defecto)", "Reglas ET Open para Snort 2.9; cargadas con -T.", "emerging-all.rules", 51368, "Snort 2.9.20"),
            (8, "Talos Registered\n(máxima CD)", "Variante con reglas comentadas activadas, salvo deleted.rules; incluye SO y preprocesador. Revalidar en VM final.", "registered-full-cd.rules", 54693, "Snort 2.9.20"),
            (9, "ET Open\n(máxima CD)", "Variante con reglas comentadas activadas y exclusiones documentadas; cargada con -T.", "emerging-all-cd.rules", 67383, "Snort 2.9.20"),
            (10, "Echap (Mobile)", "Indicadores stalkerware traducidos para Snort; 994 reglas de origen, 1.923 reglas resultantes validadas.", "echap.rules", 1923, "Snort 2.9.20"),
        ]
        for r, a, b, c, d, e in filas_snort:
            for col, valor in zip("ABCDEF", (a, b, c, d, e, fecha)):
                escribir(rs, f"{col}{r}", valor)
        escribir(rs, "P6", "https://www.snort.org/downloads")
        escribir(rs, "P7", "https://rules.emergingthreats.net/open/snort-2.9.0/")
        escribir(rs, "P10", "https://github.com/AssoEchap/stalkerware-indicators")
        for origen, destino in [(3, 33), (5, 35), (6, 36), (7, 37), (8, 38), (9, 39), (10, 40)]:
            clonar_fila(rs, origen, destino)
        escribir(rs, "A33", "SURICATA (v8.0.8)")
        filas_suri = [
            (36, "Talos Registered\n(por defecto)", "Solo reglas de texto compatibles: 45 excluidas, seis avisos de flowbits; SO y preprocesador no transferibles.", "talos-compatible.rules", 10719),
            (37, "ET Open\n(por defecto)", "Paquete Suricata; nueve reglas incompatibles excluidas. Validado con -T.", "emerging-all.rules", 51826),
            (38, "Talos Registered\n(máxima CD)", "Solo reglas de texto compatibles: 542 excluidas; 11 avisos flowbits y 28 avisos replace en modo IDS. Revalidar en VM final.", "talos-compatible-cd.rules", 48872),
            (39, "ET Open\n(máxima CD)", "Variante CD Suricata; nueve reglas incompatibles excluidas. Validada con -T.", "emerging-all-cd.rules", 67875),
            (40, "Echap (Mobile)", "Reglas nativas Suricata de indicadores stalkerware; validadas con -T.", "suricata.rules", 994),
        ]
        for r, a, b, c, d in filas_suri:
            for col, valor in zip("ABCDEF", (a, b, c, d, "Suricata 8.0.8", fecha if d is not None else None)):
                escribir(rs, f"{col}{r}", valor)
        escribir(rs, "P36", "https://www.snort.org/downloads")
        escribir(rs, "P37", "https://rules.emergingthreats.net/open/suricata-7.0.3/")
        escribir(rs, "P40", "https://github.com/AssoEchap/stalkerware-indicators")
        merges = rs.find(Q("mergeCells"))
        for referencia in ("A33:O34", "P36:U36", "P37:U37", "P40:U40"):
            ET.SubElement(merges, Q("mergeCell"), {"ref": referencia})
        merges.attrib["count"] = str(len(merges))
        for row in (16, 20):
            escribir(rs, f"B{row}", "Pendiente de acceso a la VM del tutor y de inventario de firmas Mobile")
            for col in "CDEFGH":
                escribir(rs, f"{col}{row}", None)
        rs.find(Q("dimension")).attrib["ref"] = "A1:U40"
        modificadas[rutas["Rulesets"]] = serializar_hoja(rs)

        tech = hoja(z, rutas["Techniques"])
        escribir(tech, "B1", "MITRE ATT&CK Mobile v18: técnicas del estudio")
        for row in range(3, 47):
            for col in "BCDEFGH":
                escribir(tech, f"{col}{row}", None)
        for row, datos in enumerate(datos_mobile(fuente_mitre), 3):
            for col, valor in zip("BCDEFGH", datos):
                escribir(tech, f"{col}{row}", valor)
        modificadas[rutas["Techniques"]] = serializar_hoja(tech)

        legit = hoja(z, rutas["(B) Legitimo"])
        for cel, valor in {
            "A3": f"{len(benignos)} PCAPs benignos (una población agregada)",
            "B3": descripcion_mobile,
            "C3": f"{bytes_benignos / 1e9:.2f}".replace(".", ",") + f" GB ({bytes_benignos} bytes)",
            "D3": flujos,
            "A6": fuente_mobile,
            "B7": "https://data.mendeley.com/datasets/23v73hh7r5/1",
            "B8": f"{len(benignos)} capturas agregadas; flujos IP bidireccionales por PCAP (TCP/UDP/SCTP por IP:puerto, ICMP por clase e ID, IGMP por tipo). E3/F3 pendientes de medición.",
        }.items():
            escribir(legit, cel, valor)
        modificadas[rutas["(B) Legitimo"]] = serializar_hoja(legit)
        hipervinculos = legit.find(Q("hyperlinks"))
        if hipervinculos is not None:
            enlace = next((h for h in hipervinculos if h.attrib.get("ref") == "B7"), None)
            enlace_antiguo = next((h for h in hipervinculos if h.attrib.get("ref") == "B8"), None)
            if enlace is not None or enlace_antiguo is not None:
                ruta_hoja = rutas["(B) Legitimo"]
                carpeta, nombre = ruta_hoja.rsplit("/", 1)
                ruta_rel = f"{carpeta}/_rels/{nombre}.rels"
                rels = ET.fromstring(z.read(ruta_rel))
                if enlace is not None:
                    relacion = next((r for r in rels if r.attrib.get("Id") == enlace.attrib[f"{{{REL}}}id"]), None)
                    if relacion is None:
                        raise ValueError("Falta la relación del hipervínculo B7")
                    relacion.attrib["Target"] = "https://data.mendeley.com/datasets/23v73hh7r5/1"
                if enlace_antiguo is not None:
                    id_antiguo = enlace_antiguo.attrib.get(f"{{{REL}}}id")
                    hipervinculos.remove(enlace_antiguo)
                    for r in list(rels):
                        if r.attrib.get("Id") == id_antiguo:
                            rels.remove(r)
                    modificadas[rutas["(B) Legitimo"]] = serializar_hoja(legit)
                modificadas[ruta_rel] = ET.tostring(rels, encoding="utf-8", xml_declaration=True)

        usados = set()
        for ruta in (n for n in z.namelist() if re.fullmatch(r"xl/worksheets/sheet\d+\.xml", n)):
            contenido = modificadas.get(ruta, z.read(ruta))
            for _, c in StreamET.iterparse(io.BytesIO(contenido), events=("end",)):
                if c.tag == Q("c"):
                    if c.attrib.get("t") == "s":
                        v = c.find(Q("v"))
                        if v is not None and v.text is not None:
                            usados.add(int(v.text))
                    c.clear()
        compartidas = StreamET.fromstring(z.read("xl/sharedStrings.xml"))
        for indice, item in enumerate(compartidas):
            if indice not in usados:
                item.clear()
                StreamET.SubElement(item, Q("t")).text = ""
        modificadas["xl/sharedStrings.xml"] = StreamET.tostring(compartidas, encoding="utf-8", xml_declaration=True)

        salida.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(salida, "w") as out:
            for item in z.infolist():
                out.writestr(item, modificadas.get(item.filename, z.read(item.filename)))
    return {"hojas_modificadas": list(modificadas), "pcaps_benignos": len(benignos), "bytes_benignos": bytes_benignos, "flujos_benignos": flujos}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for nombre in ("entrada", "salida", "fuente-mitre", "inventario", "denominador", "reglas"):
        p.add_argument("--" + nombre, type=Path, required=True)
    a = p.parse_args()
    print(json.dumps(actualizar(a.entrada, a.salida, a.fuente_mitre, a.inventario, a.denominador, a.reglas), ensure_ascii=False))


if __name__ == "__main__":
    main()
