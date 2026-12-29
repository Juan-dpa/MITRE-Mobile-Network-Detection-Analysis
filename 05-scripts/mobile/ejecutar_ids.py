"""Ejecuta un ruleset base sobre cada PCAP y conserva logs para el análisis."""

import argparse
import csv
import hashlib
import json
import os
import re
import shutil
import subprocess
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from pathlib import Path

from eventos import cargar_mapa, convertir_eve, normalizar_snort


RS_BASE = {"talos": "RS1", "etopen": "RS2", "talos_cd": "RS4", "etopen_cd": "RS5", "echap": "RS7"}
REGLAS_ESPERADAS = {
    "snort": {"talos": 16042, "etopen": 51368, "talos_cd": 54693, "etopen_cd": 67383, "echap": 1923},
    "suricata": {"talos": 10719, "etopen": 51826, "talos_cd": 48872, "etopen_cd": 67875, "echap": 994},
}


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


def validar(motor, binario, conf, reglas, carpeta, ruleset):
    carpeta.mkdir(parents=True, exist_ok=True)
    log_suricata = carpeta / "suricata.log"
    tamano_anterior = log_suricata.stat().st_size if log_suricata.is_file() else 0
    if motor == "snort":
        cmd = [str(binario), "-T", "-c", str(conf), "-l", str(carpeta)]
    else:
        cmd = [str(binario), "-T", "--init-errors-fatal", "-c", str(conf), "-S", str(reglas), "-l", str(carpeta)]
    prueba = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    (carpeta / "comando.json").write_text(json.dumps(cmd, ensure_ascii=False, indent=2), encoding="utf-8")
    (carpeta / "stdout.txt").write_text(prueba.stdout, encoding="utf-8")
    (carpeta / "stderr.txt").write_text(prueba.stderr, encoding="utf-8")
    estado = {"exit_code": prueba.returncode, "reglas_esperadas": REGLAS_ESPERADAS[motor][ruleset]}
    if prueba.returncode:
        (carpeta / "estado.json").write_text(json.dumps(estado, indent=2), encoding="utf-8")
        raise RuntimeError(f"Falló {motor} -T; consulta {carpeta}")
    if motor == "snort":
        cargadas = re.findall(r"(\d+) Snort rules read", prueba.stdout + prueba.stderr)
        errores = []
    else:
        contenido = log_suricata.read_bytes() if log_suricata.is_file() else b""
        contenido = contenido[tamano_anterior:] if len(contenido) >= tamano_anterior else contenido
        hallazgos = re.findall(rb"(\d+) rules successfully loaded, (\d+) rules failed, (\d+) rules skipped", contenido)
        cargadas = [int(hallazgos[-1][0])] if hallazgos else []
        errores = [int(hallazgos[-1][1]), int(hallazgos[-1][2])] if hallazgos else []
    estado["reglas_cargadas"] = int(cargadas[-1]) if cargadas else None
    estado["reglas_fallidas_o_omitidas"] = errores
    (carpeta / "estado.json").write_text(json.dumps(estado, indent=2), encoding="utf-8")
    if estado["reglas_cargadas"] != estado["reglas_esperadas"] or any(errores):
        raise RuntimeError(f"Carga parcial de reglas en {motor}/{ruleset}; consulta {carpeta / 'estado.json'}")


def leer_inventario(ruta, raiz_pcaps):
    with ruta.open(newline="", encoding="utf-8") as f:
        filas = list(csv.DictReader(f))
    vistos = set()
    for fila in filas:
        path = raiz_pcaps / Path(fila["ruta_relativa"])
        if not path.is_file():
            raise FileNotFoundError(path)
        if fila.get("bytes"):
            esperado = int(fila["bytes"])
            real = path.stat().st_size
            if real != esperado:
                raise ValueError(f"Tamaño del PCAP distinto del inventario ({esperado} frente a {real} bytes): {path}")
        if os.name == "nt" and len(str(path.resolve())) >= 260:
            raise ValueError(f"Ruta PCAP demasiado larga para Suricata/Snort en Windows ({len(str(path.resolve()))}): {path}. Usa una unidad corta con subst o ejecuta en Linux.")
        nombre = path.stem
        clave = (fila["tipo"], nombre)
        if clave in vistos:
            raise ValueError(f"Nombre de PCAP duplicado para los logs: {clave}")
        vistos.add(clave)
        yield fila, path


def ejecutar_pcap(args, raiz, mapa, fila, pcap):
    tipo = "Legitimo" if fila["tipo"] == "benigno" else "Ataques"
    estadistica_pcap = pcap.stat()
    firma_pcap = {"pcap_bytes": estadistica_pcap.st_size, "pcap_mtime_ns": estadistica_pcap.st_mtime_ns}
    salida = raiz / "ejecuciones" / args.ruleset / tipo / pcap.stem
    log = raiz / "logs" / "bases" / args.ruleset / tipo / f"{pcap.stem}.log"
    rs_log = raiz / "logs" / RS_BASE[args.ruleset] / tipo / f"{pcap.stem}.log"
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
    estado = {"pcap_id": fila["pcap_id"], "tipo": tipo, "ruleset": args.ruleset,
              "exit_code": proceso.returncode, **firma_pcap}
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
    (salida / "estado.json").write_text(json.dumps(estado, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"{args.motor}/{args.ruleset} {fila['pcap_id']}: exit={proceso.returncode} alertas={estado.get('alertas', 'ERROR')}", flush=True)
    return estado


def ejecutar(args):
    if args.ruleset not in RS_BASE:
        raise ValueError(args.ruleset)
    if not args.config.is_file():
        raise FileNotFoundError(args.config)
    raiz = args.resultados / args.motor
    entradas = list(leer_inventario(args.inventario, args.pcaps))
    validar(args.motor, args.binario, args.config, args.reglas, raiz / "validacion" / args.ruleset, args.ruleset)
    if args.solo_validar:
        print(f"{args.motor}/{args.ruleset}: configuración validada; {len(entradas)} PCAPs localizados, sin replay", flush=True)
        return
    preparar_ejecucion(args, raiz)
    mapa = cargar_mapa(args.mapa_echap) if args.motor == "snort" and args.ruleset == "echap" else {}
    estados = [None] * len(entradas)
    pendientes = []
    for indice, (fila, pcap) in enumerate(entradas):
        tipo = "Legitimo" if fila["tipo"] == "benigno" else "Ataques"
        estadistica_pcap = pcap.stat()
        firma_pcap = {"pcap_bytes": estadistica_pcap.st_size, "pcap_mtime_ns": estadistica_pcap.st_mtime_ns}
        salida = raiz / "ejecuciones" / args.ruleset / tipo / pcap.stem
        log = raiz / "logs" / "bases" / args.ruleset / tipo / f"{pcap.stem}.log"
        rs_log = raiz / "logs" / RS_BASE[args.ruleset] / tipo / f"{pcap.stem}.log"
        estado_path = salida / "estado.json"
        if args.reanudar and estado_path.is_file() and log.is_file() and rs_log.is_file():
            previo = json.loads(estado_path.read_text(encoding="utf-8"))
            if previo.get("exit_code") == 0 and all(previo.get(clave) == valor for clave, valor in firma_pcap.items()):
                estados[indice] = previo
                print(f"{args.motor}/{args.ruleset} {fila['pcap_id']}: ya completado", flush=True)
                continue
        pendientes.append((indice, fila, pcap))
    fallo = None
    if args.procesos == 1:
        for indice, fila, pcap in pendientes:
            estados[indice] = ejecutar_pcap(args, raiz, mapa, fila, pcap)
            if estados[indice]["exit_code"]:
                fallo = RuntimeError(f"Falló {args.motor}/{args.ruleset}/{fila['pcap_id']}")
                break
    else:
        with ThreadPoolExecutor(max_workers=args.procesos) as pool:
            iterador = iter(pendientes)
            activos = {}

            def siguiente():
                try:
                    indice, fila, pcap = next(iterador)
                except StopIteration:
                    return
                activos[pool.submit(ejecutar_pcap, args, raiz, mapa, fila, pcap)] = indice

            for _ in range(args.procesos):
                siguiente()
            while activos:
                terminados, _ = wait(activos, return_when=FIRST_COMPLETED)
                for futuro in terminados:
                    indice = activos.pop(futuro)
                    try:
                        estados[indice] = futuro.result()
                        if estados[indice]["exit_code"]:
                            fallo = RuntimeError(f"Falló {args.motor}/{args.ruleset}/{entradas[indice][0]['pcap_id']}")
                    except Exception as exc:
                        fallo = exc
                if fallo is None:
                    for _ in terminados:
                        siguiente()
    (raiz / "ejecuciones" / args.ruleset / "resumen.json").write_text(json.dumps([e for e in estados if e is not None], ensure_ascii=False, indent=2), encoding="utf-8")
    if fallo:
        raise fallo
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
    parser.add_argument("--solo-validar", action="store_true", help="Ejecuta -T y comprueba el inventario sin reproducir PCAPs")
    parser.add_argument("--procesos", type=int, default=1, help="PCAPs Snort simultáneos; 1 conserva la ejecución secuencial")
    args = parser.parse_args()
    if not 1 <= args.procesos <= 4 or (args.motor == "suricata" and args.procesos != 1):
        parser.error("--procesos debe estar entre 1 y 4; Suricata usa 1 proceso")
    ejecutar(args)


if __name__ == "__main__":
    main()
