"""Inicia la matriz Mobile en WSL y registra su progreso y código final."""

import argparse
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from matriz_wsl import BASES, RAIZ, validar_mapa


PROCESOS_SNORT = {"talos": 4, "etopen": 4, "talos_cd": 1, "etopen_cd": 2, "echap": 4}


def fecha():
    return datetime.now(timezone.utc).isoformat()


def guardar(path, datos):
    temporal = path.with_suffix(".tmp")
    temporal.write_text(json.dumps(datos, ensure_ascii=False, indent=2), encoding="utf-8")
    temporal.replace(path)


def vivo(pid):
    if not pid:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False


def trabajador(estado_path):
    estado = json.loads(estado_path.read_text(encoding="utf-8"))
    log = Path(estado["log"])
    with log.open("w", encoding="utf-8") as salida:
        salida.write(f"Inicio: {estado['inicio_utc']}\nComando: {estado['comando']}\n")
        salida.flush()
        try:
            resultado = subprocess.run(estado["comando"], cwd=RAIZ, stdout=salida,
                                      stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
            codigo = resultado.returncode
        except Exception as exc:
            salida.write(f"Fallo al lanzar la matriz: {exc!r}\n")
            codigo = -1
    estado = json.loads(estado_path.read_text(encoding="utf-8"))
    estado.update(fin_utc=fecha(), codigo_salida=codigo, estado="completa" if codigo == 0 else "fallida")
    guardar(estado_path, estado)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=RAIZ / "05-scripts/config/ejecucion_wsl.local.json")
    parser.add_argument("--worker", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if os.name != "posix":
        parser.error("Este lanzador se ejecuta dentro de WSL")
    if args.worker:
        trabajador(args.worker)
        return
    ajustes = json.loads(args.config.read_text(encoding="utf-8"))
    validar_mapa(ajustes)
    corridas = Path(ajustes["resultados"]).parent / "corridas"
    corridas.mkdir(parents=True, exist_ok=True)
    activo = corridas / "activa.json"
    if activo.is_file():
        anterior = json.loads(activo.read_text(encoding="utf-8"))
        if anterior.get("estado") == "en curso" and vivo(anterior.get("pid")):
            raise RuntimeError(f"Ya hay una matriz activa: PID {anterior['pid']}, {activo}")
    identificador = datetime.now(timezone.utc).strftime("matriz-%Y%m%dT%H%M%SZ")
    carpeta = corridas / identificador
    carpeta.mkdir()
    comando = [sys.executable, "-u", str(RAIZ / "05-scripts/mobile/matriz_wsl.py"),
               "--config", str(args.config.resolve()), "--motor", "ambos", "--fase", "completo"]
    for base in BASES:
        comando += ["--procesos-snort", f"{base}={PROCESOS_SNORT[base]}"]
    estado_path = carpeta / "estado.json"
    estado = {"estado": "en curso", "inicio_utc": fecha(), "pid": None,
              "log": str(carpeta / "matriz.log"), "comando": comando,
              "procesos_snort": PROCESOS_SNORT, "resultados": ajustes["resultados"]}
    guardar(estado_path, estado)
    with open(os.devnull, "rb") as entrada, open(os.devnull, "wb") as salida:
        proceso = subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "--worker", str(estado_path)],
                                   cwd=RAIZ, stdin=entrada, stdout=salida, stderr=salida,
                                   start_new_session=True)
    estado["pid"] = proceso.pid
    guardar(estado_path, estado)
    guardar(activo, {"estado": "en curso", "pid": proceso.pid, "estado_path": str(estado_path)})
    print(json.dumps({"pid": proceso.pid, "estado": str(estado_path), "log": estado["log"]}, ensure_ascii=False))


if __name__ == "__main__":
    main()
