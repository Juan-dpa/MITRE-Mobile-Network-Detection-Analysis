"""Añade a una copia del Excel integrado las podas GM Snort/Suricata Mobile.

Requiere los 36 resúmenes (RS1–RS9 × Pri_4…Pri_1) de
optimo_Snort_GM_v4.py. No interpreta resultados FG/PA.
"""

import argparse
import hashlib
import json
import re
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

from actualizar_excel_mobile import escribir, hoja, rutas_hojas, serializar_hoja
from volcar_resultados_excel_integrado import letra, texto_celda, cadenas_compartidas


HOJAS = {4: "T5 (Pru) S<=4,FG>=1", 3: "T5 (Pru) S<=3,FG>=2",
         2: "T5 (Pru) S<=2,FG>=3", 1: "T5 (Pru) S<=1,FG>=4"}
SECCIONES = {"CONSERVATIVE PRUNING": {"gm": 15, "removed": 17, "count": 18,
                                      "total": 19, "tpr": 20, "tp": 21, "tp_diff": 22,
                                      "fp": 23, "fp_diff": 24, "usab": 26},
             "AGRESIVE PRUNING": {"gm": 43, "removed": 44, "count": 45,
                                   "total": 46, "tpr": 47, "tp": 48, "tp_diff": 49,
                                   "fp": 50, "fp_diff": 51, "usab": 53}}
CLAVES = {"G-Mean": "gm", "Detection Rate (PCAPs)": "tpr",
          "Raw Alerts (Attacks)": "tp", "Diff Alerts/Flow (Attacks)": "tp_diff",
          "Raw Alerts (Legitimate)": "fp", "Diff Alerts/Flow (Legitimate)": "fp_diff",
          "Raw Alerts (Total)": "total",
          "FTTAR (FP_Diff/Flow / TP_Diff/Flow)": "usab",
          "Usability correlated (FP_Diff/Flow / TP_Diff/Flow)": "usab",
          "Removed GID:SID": "removed"}


def leer_resumen(ruta):
    bloques = {}
    actual = None
    for linea in ruta.read_text(encoding="utf-8").splitlines():
        if linea.startswith("[") and linea.endswith("]"):
            actual = linea[1:-1]
            bloques[actual] = {}
            continue
        if actual is None or ": " not in linea:
            continue
        clave, valor = linea.split(": ", 1)
        if clave in CLAVES:
            campo = CLAVES[clave]
            if campo in bloques[actual]:
                raise ValueError(f"Métrica duplicada en {ruta}: {campo}")
            bloques[actual][campo] = valor
    salida = {}
    for nombre in SECCIONES:
        datos = bloques.get(nombre, {})
        if set(datos) != set(CLAVES.values()):
            raise ValueError(f"Resumen de poda incompleto en {ruta}: {nombre}")
        removidas = [] if datos["removed"] == "None" else datos["removed"].split(", ")
        if any(not re.fullmatch(r"\d+:\d+", x) for x in removidas):
            raise ValueError(f"GID:SID inválido en {ruta}")
        parsed = {k: int(datos[k]) for k in ("tp", "tp_diff", "fp", "fp_diff", "total")}
        parsed.update({k: float(datos[k]) for k in ("gm", "tpr")})
        parsed["usab"] = None if datos["usab"].startswith("N/A") else float(datos["usab"])
        parsed["removed"] = ", ".join(removidas) or "None"
        parsed["count"] = len(removidas)
        if (parsed["total"] != parsed["tp"] + parsed["fp"] or
                not 0 <= parsed["gm"] <= 1 or not 0 <= parsed["tpr"] <= 1 or
                any(parsed[k] < 0 for k in ("tp", "tp_diff", "fp", "fp_diff"))):
            raise ValueError(f"Valores de poda incoherentes en {ruta}: {nombre}")
        salida[nombre] = parsed
    return salida


def volcar(entrada, salida, podas, motor):
    if motor not in {"snort", "suricata"}:
        raise ValueError(motor)
    if entrada.resolve() == salida.resolve():
        raise ValueError("El libro de entrada no se puede sobrescribir")
    if salida.exists() or salida.with_suffix(".procedencia.json").exists():
        raise FileExistsError("El Excel o su procedencia ya existe; use una ruta nueva")
    procedencia = entrada.with_suffix(".procedencia.json")
    if not procedencia.is_file():
        raise ValueError("Falta la procedencia del Excel creado por reconstruir_excel_mobile.py")
    estado = json.loads(procedencia.read_text(encoding="utf-8"))
    if motor not in estado["motores_actualizados"]:
        raise ValueError(f"El Excel de entrada no contiene métricas nuevas de {motor}")
    informes = {}
    hashes = {}
    for prioridad in HOJAS:
        for numero in range(1, 10):
            ruta = podas / f"RS{numero}" / f"Pri_{prioridad}" / "3_Optimization_Summary.txt"
            informes[(prioridad, numero)] = leer_resumen(ruta)
            hashes[str(ruta)] = hashlib.sha256(ruta.read_bytes()).hexdigest()
    with zipfile.ZipFile(entrada) as origen:
        if origen.testzip() is not None:
            raise ValueError("Excel de entrada dañado")
        rutas = rutas_hojas(origen)
        cadenas = cadenas_compartidas(origen)
        cambios = {}
        base = 2 if motor == "snort" else 11
        for prioridad, nombre in HOJAS.items():
            root = hoja(origen, rutas[nombre])
            if texto_celda(root, f"{letra(base)}3", cadenas) != "RS1":
                raise ValueError(f"Bloque {motor} inesperado en {nombre}")
            # La copia puede proceder de una plantilla con podas antiguas.
            # Borramos solo las secciones pendientes del motor que se importa.
            for numero in range(1, 10):
                col = letra(base + numero - 1)
                for fila in (*range(15, 35), *range(43, 62)):
                    escribir(root, f"{col}{fila}", None)
            for numero in range(1, 10):
                col = letra(base + numero - 1)
                for seccion, filas in SECCIONES.items():
                    datos = informes[(prioridad, numero)][seccion]
                    for clave, fila in filas.items():
                        valor = datos[clave] if datos[clave] is not None else "N/A (TP=0)"
                        escribir(root, f"{col}{fila}", valor)
            motores_poda = sorted(set(estado.get("podas", {})) | {motor})
            etiqueta = ", ".join(motores_poda)
            escribir(root, "A14", f"Conservative pruning — Mobile: {etiqueta}")
            escribir(root, "A42", f"Aggressive pruning — Mobile: {etiqueta}")
            cambios[rutas[nombre]] = serializar_hoja(root)
        salida.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(salida, "w") as destino:
            for item in origen.infolist():
                destino.writestr(item, cambios.get(item.filename, origen.read(item.filename)))
    with zipfile.ZipFile(salida) as comprobacion:
        if comprobacion.testzip() is not None:
            raise ValueError("Falló el Excel de podas")
        for ruta in cambios:
            ET.fromstring(comprobacion.read(ruta))
    manifiesto = dict(estado)
    manifiesto["podas"] = dict(estado.get("podas", {}))
    manifiesto["podas"][motor] = {"resumenes_sha256": hashes}
    salida.with_suffix(".procedencia.json").write_text(
        json.dumps(manifiesto, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return {"motor": motor, "resumenes": len(hashes), "hojas": len(cambios), "excel": str(salida)}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--entrada", type=Path, required=True)
    p.add_argument("--salida", type=Path, required=True)
    p.add_argument("--podas", type=Path, required=True)
    p.add_argument("--motor", choices=("snort", "suricata"), required=True)
    args = p.parse_args()
    print(json.dumps(volcar(args.entrada, args.salida, args.podas, args.motor), ensure_ascii=False))


if __name__ == "__main__":
    main()
