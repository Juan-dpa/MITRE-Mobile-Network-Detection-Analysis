"""Ejecuta un ruleset base sobre cada PCAP y conserva logs para el análisis."""

import argparse
import csv
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

from eventos import cargar_mapa, convertir_eve, normalizar_snort


RS_BASE = {"talos": "RS1", "etopen": "RS2", "talos_cd": "RS4", "etopen_cd": "RS5", "echap": "RS7"}


def huella(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as archivo:
        for bloque in iter(lambda: archivo.read(1024 * 1024), b""):
            digest.update(bloque)
    return digest.hexdigest()


def preparar_ejecucion(args, raiz):
    if not args.reglas or not args.reglas.is_file():
        raise FileNotFoundError("Falta el fichero de reglas de la combinación")
    if args.motor == "snort" and f"include {args.reglas.resolve().as_posix()}" not in args.config.read_text(encoding="utf-8", errors="replace"):
        raise ValueError("La configuración Snort no incluye el fichero indicado por --reglas")
    if args.motor == "snort" and args.ruleset == "echap" and (not args.mapa_echap or not args.mapa_echap.is_file()):
        raise FileNotFoundError("Echap/Snort requiere --mapa-echap")
    archivos = {"binario": args.binario, "config": args.config, "reglas": args.reglas, "inventario": args.inventario}
    if args.mapa_echap and args.motor == "snort" and args.ruleset == "echap":
        archivos["mapa_echap"] = args.mapa_echap
    huellas = {nombre: huella(path) for nombre, path in archivos.items()}
    manifest = raiz / "ejecuciones" / args.ruleset / "manifest.json"
    base_logs = raiz / "logs" / "bases" / args.ruleset
    if manifest.exists():
        anterior = json.loads(manifest.read_text(encoding="utf-8"))
        if not args.reanudar:
            raise FileExistsError(f"Ya existe esta ejecución: {manifest}. Usa --reanudar solo si quieres continuarla.")
        if anterior != huellas:
            raise ValueError(f"Los archivos cambiaron desde la ejecución inicial: {manifest}")
    else:
        if args.reanudar or (manifest.parent.exists() and any(manifest.parent.iterdir())) or (base_logs.exists() and any(base_logs.iterdir())):
            raise FileExistsError(f"Hay salidas sin manifiesto verificable para {args.ruleset}; usa otro directorio --resultados")
        manifest.parent.mkdir(parents=True, exist_ok=True)
        manifest.write_text(json.dumps(huellas, indent=2), encoding="utf-8")


def validar(motor, binario, conf, reglas, carpeta):
    carpeta.mkdir(parents=True, exist_ok=True)
    if motor == "snort":
        cmd = [str(binario), "-T", "-c", str(conf), "-l", str(carpeta)]
    else:
        cmd = [str(binario), "-T", "--init-errors-fatal", "-c", str(conf), "-S", str(reglas), "-l", str(carpeta)]
    prueba = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    (carpeta / "comando.json").write_text(json.dumps(cmd, ensure_ascii=False, indent=2), encoding="utf-8")
    (carpeta / "stdout.txt").write_text(prueba.stdout, encoding="utf-8")
    (carpeta / "stderr.txt").write_text(prueba.stderr, encoding="utf-8")
    (carpeta / "estado.json").write_text(json.dumps({"exit_code": prueba.returncode}, indent=2), encoding="utf-8")
    if prueba.returncode:
        raise RuntimeError(f"Falló {motor} -T; consulta {carpeta}")


def leer_inventario(ruta, raiz_pcaps):
    with ruta.open(newline="", encoding="utf-8") as f:
        filas = list(csv.DictReader(f))
    vistos = set()
    for fila in filas:
        path = raiz_pcaps / Path(fila["ruta_relativa"])
        if not path.is_file():
            raise FileNotFoundError(path)
        if os.name == "nt" and len(str(path.resolve())) >= 260:
            raise ValueError(f"Ruta PCAP demasiado larga para Suricata/Snort en Windows ({len(str(path.resolve()))}): {path}. Usa una unidad corta con subst o ejecuta en Linux.")
        nombre = path.stem
        clave = (fila["tipo"], nombre)
        if clave in vistos:
            raise ValueError(f"Nombre de PCAP duplicado para los logs: {clave}")
        vistos.add(clave)
        yield fila, path


def ejecutar(args):
    if args.ruleset not in RS_BASE:
        raise ValueError(args.ruleset)
    if not args.config.is_file():
        raise FileNotFoundError(args.config)
    raiz = args.resultados / args.motor
    entradas = list(leer_inventario(args.inventario, args.pcaps))
    validar(args.motor, args.binario, args.config, args.reglas, raiz / "validacion" / args.ruleset)
    preparar_ejecucion(args, raiz)
    mapa = cargar_mapa(args.mapa_echap) if args.motor == "snort" and args.ruleset == "echap" else {}
    estados = []
    for fila, pcap in entradas:
        tipo = "Legitimo" if fila["tipo"] == "benigno" else "Ataques"
        salida = raiz / "ejecuciones" / args.ruleset / tipo / pcap.stem
        log = raiz / "logs" / "bases" / args.ruleset / tipo / f"{pcap.stem}.log"
        rs_log = raiz / "logs" / RS_BASE[args.ruleset] / tipo / f"{pcap.stem}.log"
        estado_path = salida / "estado.json"
        if args.reanudar and estado_path.is_file() and log.is_file() and rs_log.is_file():
            previo = json.loads(estado_path.read_text(encoding="utf-8"))
            if previo.get("exit_code") == 0:
                estados.append(previo)
                print(f"{args.motor}/{args.ruleset} {fila['pcap_id']}: ya completado", flush=True)
                continue
        salida.mkdir(parents=True, exist_ok=True)
        intento = salida / f"intento_{len(list(salida.glob('intento_*'))) + 1}"
        intento.mkdir()
        log.parent.mkdir(parents=True, exist_ok=True)
        rs_log.parent.mkdir(parents=True, exist_ok=True)
        if args.motor == "snort":
            cmd = [str(args.binario), "-c", str(args.config), "-r", str(pcap), "-A", "fast", "-N", "-l", str(intento), "-y", "-U", "-k", "none"]
        else:
            cmd = [str(args.binario), "-c", str(args.config), "-S", str(args.reglas), "-r", str(pcap), "-l", str(intento), "-k", "none", "--init-errors-fatal"]
        proceso = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
        (intento / "comando.json").write_text(json.dumps(cmd, ensure_ascii=False, indent=2), encoding="utf-8")
        (intento / "stdout.txt").write_text(proceso.stdout, encoding="utf-8")
        (intento / "stderr.txt").write_text(proceso.stderr, encoding="utf-8")
        estado = {"pcap_id": fila["pcap_id"], "tipo": tipo, "ruleset": args.ruleset, "exit_code": proceso.returncode}
        if proceso.returncode == 0:
            if args.motor == "snort":
                candidatos = [intento / "alert_fast.txt", intento / "alert"]
                origen = next((p for p in candidatos if p.is_file()), None)
                if origen:
                    normalizar_snort(origen, log, mapa)
                else:
                    log.write_text("", encoding="utf-8")
            else:
                eve = intento / "eve.json"
                if not eve.is_file():
                    raise RuntimeError(f"Suricata terminó sin eve.json: {intento}")
                convertir_eve(eve, log)
            shutil.copyfile(log, rs_log)
            estado["alertas"] = sum(1 for linea in log.open(encoding="utf-8") if "[**] [" in linea)
        estado_path.write_text(json.dumps(estado, ensure_ascii=False, indent=2), encoding="utf-8")
        estados.append(estado)
        print(f"{args.motor}/{args.ruleset} {fila['pcap_id']}: exit={proceso.returncode} alertas={estado.get('alertas', 'ERROR')}", flush=True)
        if proceso.returncode:
            break
    (raiz / "ejecuciones" / args.ruleset / "resumen.json").write_text(json.dumps(estados, ensure_ascii=False, indent=2), encoding="utf-8")
    if any(e["exit_code"] for e in estados):
        raise RuntimeError(f"Una ejecución falló; ver {raiz / 'ejecuciones' / args.ruleset}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--motor", choices=["snort", "suricata"], required=True)
    parser.add_argument("--binario", type=Path, required=True)
    parser.add_argument("--config", type=Path, required=True, help="snort.conf del RS o suricata.yaml")
    parser.add_argument("--reglas", type=Path, required=True, help="Reglas del RS; en Snort deben coincidir con el include de --config")
    parser.add_argument("--ruleset", choices=list(RS_BASE), required=True)
    parser.add_argument("--mapa-echap", type=Path)
    parser.add_argument("--pcaps", type=Path, required=True)
    parser.add_argument("--inventario", type=Path, required=True)
    parser.add_argument("--resultados", type=Path, required=True)
    parser.add_argument("--reanudar", action="store_true", help="Continuar solo si binario, configuración, reglas e inventario conservan su SHA-256")
    args = parser.parse_args()
    ejecutar(args)


if __name__ == "__main__":
    main()
