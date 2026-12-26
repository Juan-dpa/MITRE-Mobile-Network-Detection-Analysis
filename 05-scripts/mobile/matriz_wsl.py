"""Prepara, prueba y ejecuta la matriz Mobile Snort/Suricata en WSL.

La fase predeterminada solo valida las diez configuraciones: no reproduce PCAPs.
"""

import argparse
import csv
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from parametros_mobile import RAIZ


BASES = ("talos", "etopen", "talos_cd", "etopen_cd", "echap")
REGLAS = {
    "snort": {
        "talos": "snort/talos/registered-full.rules",
        "etopen": "snort/etopen/emerging-all.rules",
        "talos_cd": "snort/talos/registered-full-cd.rules",
        "etopen_cd": "snort/etopen/emerging-all-cd.rules",
        "echap": "snort/echap/echap.rules",
    },
    "suricata": {
        "talos": "suricata/talos/talos-validado.rules",
        "etopen": "suricata/etopen/emerging-all-validado.rules",
        "talos_cd": "suricata/talos/talos-cd-compatible.rules",
        "etopen_cd": "suricata/etopen/emerging-all-cd-validado.rules",
        "echap": "suricata/echap/suricata.rules",
    },
}
VERSIONES = {"snort": r"\b2\.9\.20\b", "suricata": r"\b8\.0\.8\b"}


def ruta(valor):
    path = Path(valor).expanduser()
    if not path.is_absolute():
        raise ValueError(f"La configuración WSL requiere ruta absoluta: {valor}")
    return path


def sha256(archivo):
    digest = hashlib.sha256()
    with archivo.open("rb") as entrada:
        for bloque in iter(lambda: entrada.read(1024 * 1024), b""):
            digest.update(bloque)
    return digest.hexdigest()


def validar_mapa(ajustes):
    meta = RAIZ / "02-analysis/metadata/inventario/mapa_ataques_tecnicas.fuente.json"
    mapa = RAIZ / "02-analysis/metadata/inventario/mapa_ataques_tecnicas.csv"
    if not meta.is_file() or not mapa.is_file():
        raise FileNotFoundError("Falta el mapa PCAP-técnica o su fuente")
    fuente = json.loads(meta.read_text(encoding="utf-8"))
    if fuente["inventario_sha256"] != sha256(ruta(ajustes["inventario"])):
        raise ValueError("El inventario cambió desde que se extrajo el mapa de técnicas")
    if "excel" in ajustes and fuente["excel_sha256"] != sha256(ruta(ajustes["excel"])):
        raise ValueError("El Excel Mobile cambió desde que se extrajo el mapa de técnicas; regenerar el CSV antes del replay")


def lanzar(comando, entorno):
    print("$", " ".join(str(p) for p in comando), flush=True)
    subprocess.run([str(p) for p in comando], env=entorno, check=True)


def seleccionar_prueba(inventario, destino):
    with inventario.open(newline="", encoding="utf-8") as archivo:
        lector = csv.DictReader(archivo)
        cabecera = lector.fieldnames
        filas = list(lector)
    elegidas = []
    for tipo in ("ataque", "benigno"):
        elegidas.append(next((fila for fila in filas if fila["tipo"] == tipo), None))
    if not all(elegidas):
        raise ValueError("El inventario no contiene un PCAP de cada tipo")
    destino.parent.mkdir(parents=True, exist_ok=True)
    with destino.open("w", newline="", encoding="utf-8") as archivo:
        escritor = csv.DictWriter(archivo, fieldnames=cabecera)
        escritor.writeheader()
        escritor.writerows(elegidas)
    return destino


def validar_ejecuciones(resultados, motor, inventario, pcaps):
    with inventario.open(newline="", encoding="utf-8") as archivo:
        esperados = {fila["pcap_id"]: pcaps / fila["ruta_relativa"] for fila in csv.DictReader(archivo)}
    for base in BASES:
        carpeta = resultados / motor / "ejecuciones" / base
        manifest = carpeta / "manifest.json"
        resumen = carpeta / "resumen.json"
        if not manifest.is_file() or not resumen.is_file():
            raise FileNotFoundError(f"Falta manifiesto o resumen de {motor}/{base}: {carpeta}")
        estados = json.loads(resumen.read_text(encoding="utf-8"))
        observados = {fila["pcap_id"] for fila in estados}
        if observados != set(esperados) or len(estados) != len(esperados) or any(fila["exit_code"] != 0 for fila in estados):
            raise ValueError(f"Ejecución incompleta o fallida: {motor}/{base}")
        for fila in estados:
            estadistica = esperados[fila["pcap_id"]].stat()
            if fila.get("pcap_bytes") != estadistica.st_size or fila.get("pcap_mtime_ns") != estadistica.st_mtime_ns:
                raise ValueError(f"PCAP modificado desde el replay: {motor}/{base}/{fila['pcap_id']}")


def ejecutar_motor(motor, ajustes, globales, fase, procesos_snort=None):
    codigo = RAIZ / "05-scripts/mobile"
    binario = ruta(ajustes["binario"])
    reglas_raiz = ruta(globales["rulesets"])
    pcaps = ruta(globales["pcaps"])
    inventario = ruta(globales["inventario"])
    resultados = ruta(globales["resultados"])
    entorno = os.environ.copy()
    if motor == "suricata":
        biblioteca = ruta(ajustes["bibliotecas"])
        if not biblioteca.is_dir():
            raise FileNotFoundError(biblioteca)
        entorno["LD_LIBRARY_PATH"] = str(biblioteca) + (":" + entorno["LD_LIBRARY_PATH"] if entorno.get("LD_LIBRARY_PATH") else "")
    version = subprocess.run([str(binario), "-V"], env=entorno, text=True, capture_output=True, check=True)
    if not re.search(VERSIONES[motor], version.stdout + version.stderr):
        raise ValueError(f"Binario {motor} incorrecto: {binario}\n{version.stdout}{version.stderr}")
    if fase == "prueba":
        inventario = seleccionar_prueba(inventario, resultados / "pruebas" / "inventario.csv")
        resultados = resultados / "pruebas"
    if fase == "postprocesar":
        validar_ejecuciones(resultados, motor, inventario, pcaps)
        raiz_logs = resultados / motor / "logs"
        lanzar([sys.executable, codigo / "fusionar.py", "--raiz", raiz_logs,
                "--composicion", RAIZ / "05-scripts/config/rulesets.json", "--inventario", inventario], entorno)
        intermedios = resultados / motor / "intermedios"
        lanzar([sys.executable, codigo / "resumen_benigno.py", "--logs", raiz_logs,
                "--inventario", inventario, "--salida", intermedios / "resumen_benigno.csv"], entorno)
        lanzar([sys.executable, codigo / "procesar_logs_mobile.py", "--motor", motor,
                "--logs", raiz_logs, "--inventario", inventario, "--salida", intermedios], entorno)
        lanzar([sys.executable, codigo / "resumen_ataques_mobile.py", "--motor", motor,
                "--logs", raiz_logs, "--inventario", inventario,
                "--mapa", RAIZ / "02-analysis/metadata/inventario/mapa_ataques_tecnicas.csv",
                "--salida", intermedios / "resumen_ataques_por_tecnica.csv"], entorno)
        return
    for base in BASES:
        reglas = reglas_raiz / REGLAS[motor][base]
        config = ruta(ajustes["configuracion"] if motor == "suricata" else str(ruta(ajustes["configuraciones"]) / f"snort_{base}.conf"))
        for archivo in (binario, reglas, config, inventario):
            if not archivo.is_file():
                raise FileNotFoundError(archivo)
        comando = [sys.executable, codigo / "ejecutar_ids.py", "--motor", motor,
                   "--binario", binario, "--config", config, "--reglas", reglas,
                   "--ruleset", base, "--pcaps", pcaps, "--inventario", inventario,
                   "--resultados", resultados]
        if motor == "snort" and base == "echap":
            comando += ["--mapa-echap", RAIZ / "02-analysis/metadata/inventario/echap_sid_map.csv"]
        if motor == "snort" and fase in {"prueba", "completo"}:
            comando += ["--procesos", (procesos_snort or {}).get(base, 1)]
        if fase == "validar":
            comando.append("--solo-validar")
        elif fase in {"completo", "prueba"} and (resultados / motor / "ejecuciones" / base / "manifest.json").exists():
            comando.append("--reanudar")
        lanzar(comando, entorno)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True, help="JSON de rutas absolutas WSL")
    parser.add_argument("--motor", choices=["snort", "suricata", "ambos"], default="ambos")
    parser.add_argument("--fase", choices=["validar", "prueba", "completo", "postprocesar"], default="validar")
    parser.add_argument("--procesos-snort", action="append", default=[], metavar="BASE=N",
                        help="Concurrencia por base Snort (talos, etopen, talos_cd, etopen_cd, echap); repetir por base")
    args = parser.parse_args()
    procesos_snort = {}
    for valor in args.procesos_snort:
        base, separador, numero = valor.partition("=")
        if not separador or base not in BASES or not numero.isdecimal() or not 1 <= int(numero) <= 4 or base in procesos_snort:
            parser.error(f"--procesos-snort inválido o duplicado: {valor}")
        procesos_snort[base] = int(numero)
    ajustes = json.loads(args.config.read_text(encoding="utf-8"))
    validar_mapa(ajustes)
    motores = ("snort", "suricata") if args.motor == "ambos" else (args.motor,)
    if args.fase in {"prueba", "completo"}:
        for motor in motores:
            ejecutar_motor(motor, ajustes["motores"][motor], ajustes, "validar")
    for motor in motores:
        ejecutar_motor(motor, ajustes["motores"][motor], ajustes, args.fase, procesos_snort)
        if args.fase == "completo":
            ejecutar_motor(motor, ajustes["motores"][motor], ajustes, "postprocesar")
    print(f"Fase {args.fase} finalizada para {', '.join(motores)}")


if __name__ == "__main__":
    main()
