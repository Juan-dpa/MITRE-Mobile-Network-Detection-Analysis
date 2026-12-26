"""Mide procesos Snort independientes sin escribir en la matriz de resultados."""

import argparse
import csv
import hashlib
import json
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path


QUANTILES = (0.60, 0.70, 0.80, 0.90)


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def leer_memoria():
    valores = {}
    for linea in Path("/proc/meminfo").read_text().splitlines():
        clave, _, resto = linea.partition(":")
        if clave in {"MemAvailable", "SwapFree"}:
            valores[clave] = int(resto.split()[0])
    return valores


def rss_kib(pid):
    try:
        for linea in Path(f"/proc/{pid}/status").read_text().splitlines():
            if linea.startswith("VmRSS:"):
                return int(linea.split()[1])
    except FileNotFoundError:
        pass
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--salida", type=Path, required=True)
    parser.add_argument("--base", choices=("talos", "etopen", "talos_cd", "etopen_cd", "echap"), required=True)
    parser.add_argument("--procesos", type=int, nargs="+", default=(1, 2, 3, 4, 1))
    parser.add_argument("--mayor", action="store_true", help="Usa solo el PCAP benigno mayor para medir su RSS")
    args = parser.parse_args()
    cfg = json.loads(args.config.read_text(encoding="utf-8"))
    snort = cfg["motores"]["snort"]
    binario = Path(snort["binario"])
    conf = Path(snort["configuraciones"]) / f"snort_{args.base}.conf"
    with Path(cfg["inventario"]).open(newline="", encoding="utf-8") as f:
        benignos = sorted((int(fila["bytes"]), fila["ruta_relativa"])
                          for fila in csv.DictReader(f) if fila["tipo"] == "benigno")
    seleccion = [benignos[-1]] if args.mayor else [benignos[int((len(benignos) - 1) * q)] for q in QUANTILES]
    for _, nombre in seleccion:
        if not (Path(cfg["pcaps"]) / nombre).is_file():
            raise FileNotFoundError(nombre)
    if not binario.is_file() or not conf.is_file():
        raise FileNotFoundError(f"Falta Snort o su configuración: {binario}, {conf}")
    version = subprocess.run([binario, "-V"], capture_output=True, text=True, check=True)
    if "2.9.20" not in version.stdout + version.stderr:
        raise ValueError("El binario no es Snort 2.9.20")

    resultados = []
    with tempfile.TemporaryDirectory(prefix="mobile_snort_bench_") as temporal:
        for repeticion, procesos in enumerate(args.procesos):
            if not 1 <= procesos <= 4:
                raise ValueError("El ensayo admite entre uno y cuatro procesos")
            if resultados and procesos * resultados[0]["rss_kib"] > 0.75 * leer_memoria()["MemAvailable"]:
                print(f"{procesos} proceso(s): omitidos por límite de memoria (75 % de MemAvailable)", flush=True)
                continue
            carpeta = Path(temporal) / f"p{procesos}_r{repeticion}"
            activos = set()
            candado = threading.Lock()
            detener = threading.Event()
            picos = {"rss_kib": 0, "mem_disponible_kib": leer_memoria()["MemAvailable"],
                     "swap_libre_kib": leer_memoria()["SwapFree"]}

            def vigilar():
                while not detener.is_set():
                    with candado:
                        pids = tuple(activos)
                    picos["rss_kib"] = max(picos["rss_kib"], sum(rss_kib(pid) for pid in pids))
                    memoria = leer_memoria()
                    picos["mem_disponible_kib"] = min(picos["mem_disponible_kib"], memoria["MemAvailable"])
                    picos["swap_libre_kib"] = min(picos["swap_libre_kib"], memoria["SwapFree"])
                    detener.wait(0.1)

            def ejecutar(indice, entrada):
                tamano, nombre = entrada
                destino = carpeta / str(indice)
                destino.mkdir(parents=True)
                comando = [str(binario), "-c", str(conf), "-r", str(Path(cfg["pcaps"]) / nombre),
                           "-A", "fast", "-N", "-l", str(destino), "-y", "-U", "-k", "none"]
                inicio = time.perf_counter()
                with subprocess.Popen(comando, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                      text=True, errors="replace") as proceso:
                    with candado:
                        activos.add(proceso.pid)
                    try:
                        stdout, stderr = proceso.communicate()
                    except BaseException:
                        proceso.terminate()
                        proceso.wait()
                        raise
                    finally:
                        with candado:
                            activos.remove(proceso.pid)
                    if proceso.returncode:
                        raise RuntimeError(f"{nombre}: exit={proceso.returncode}\n{stdout[-2000:]}\n{stderr[-2000:]}")
                alertas = next((p for p in (destino / "alert_fast.txt", destino / "alert") if p.is_file()), None)
                return {"pcap": nombre, "bytes": tamano, "segundos": round(time.perf_counter() - inicio, 3),
                        "alertas_sha256": sha256(alertas) if alertas else hashlib.sha256(b"").hexdigest(),
                        "alertas": sum(1 for _ in alertas.open("rb")) if alertas else 0}

            observador = threading.Thread(target=vigilar, daemon=True)
            inicio = time.perf_counter()
            observador.start()
            try:
                with ThreadPoolExecutor(max_workers=procesos) as pool:
                    futuros = {pool.submit(ejecutar, i, entrada): i for i, entrada in enumerate(seleccion)}
                    casos = [None] * len(seleccion)
                    for futuro in as_completed(futuros):
                        casos[futuros[futuro]] = futuro.result()
            finally:
                detener.set()
                observador.join()
            resultado = {"procesos": procesos, "repeticion": repeticion,
                         "segundos": round(time.perf_counter() - inicio, 3), **picos, "casos": casos}
            resultados.append(resultado)
            print(f"{procesos} proceso(s): {resultado['segundos']} s; "
                  f"RSS máximo aproximado {picos['rss_kib']/1024:.0f} MiB; "
                  f"memoria disponible mínima {picos['mem_disponible_kib']/1024:.0f} MiB", flush=True)

    referencia = [(x["alertas"], x["alertas_sha256"]) for x in resultados[0]["casos"]]
    for resultado in resultados[1:]:
        if [(x["alertas"], x["alertas_sha256"]) for x in resultado["casos"]] != referencia:
            raise RuntimeError(f"Alertas distintas con {resultado['procesos']} procesos")
    comparacion = "idénticas" if any(x["procesos"] > 1 for x in resultados) else "solo repeticiones secuenciales"
    informe = {"motor": "Snort 2.9.20", "base": args.base, "modo": "PCAPs independientes",
               "muestra": "mayor benigno" if args.mayor else "cuatro cuantiles benignos",
               "comparacion_alertas": comparacion, "resultados": resultados}
    args.salida.parent.mkdir(parents=True, exist_ok=True)
    args.salida.write_text(json.dumps(informe, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Comparación de alertas: {comparacion}; informe: {args.salida}")


if __name__ == "__main__":
    main()
