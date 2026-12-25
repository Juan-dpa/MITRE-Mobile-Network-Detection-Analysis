"""Compara salidas reales del ejecutor Snort secuencial y concurrente."""

import argparse
import csv
import hashlib
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from benchmark_paralelismo_snort import QUANTILES


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--salida", type=Path, required=True)
    args = parser.parse_args()
    cfg = json.loads(args.config.read_text(encoding="utf-8"))
    base = "etopen_cd"
    with Path(cfg["inventario"]).open(newline="", encoding="utf-8") as f:
        filas = list(csv.DictReader(f))
    benignos = sorted(((int(fila["bytes"]), fila) for fila in filas if fila["tipo"] == "benigno"), key=lambda x: x[0])
    seleccion = [benignos[int((len(benignos) - 1) * q)][1] for q in QUANTILES]
    with tempfile.TemporaryDirectory(prefix="mobile_runner_compare_") as temporal:
        raiz = Path(temporal)
        inventario = raiz / "inventario.csv"
        with inventario.open("w", newline="", encoding="utf-8") as f:
            escritor = csv.DictWriter(f, fieldnames=filas[0].keys())
            escritor.writeheader()
            escritor.writerows(seleccion)
        tiempos = {}
        huellas = {}
        for procesos in (1, 2):
            resultados = raiz / f"p{procesos}"
            comando = [sys.executable, str(Path(__file__).with_name("ejecutar_ids.py")),
                       "--motor", "snort", "--binario", cfg["motores"]["snort"]["binario"],
                       "--config", str(Path(cfg["motores"]["snort"]["configuraciones"]) / f"snort_{base}.conf"),
                       "--reglas", str(Path(cfg["rulesets"]) / "snort/etopen/emerging-all-cd.rules"),
                       "--ruleset", base, "--pcaps", cfg["pcaps"], "--inventario", str(inventario),
                       "--resultados", str(resultados), "--procesos", str(procesos)]
            inicio = time.perf_counter()
            subprocess.run(comando, check=True)
            tiempos[str(procesos)] = round(time.perf_counter() - inicio, 3)
            estados = json.loads((resultados / f"snort/ejecuciones/{base}/resumen.json").read_text())
            if [x["pcap_id"] for x in estados] != [x["pcap_id"] for x in seleccion]:
                raise RuntimeError(f"El resumen con {procesos} procesos cambió el orden del inventario")
            if any(x["exit_code"] or "alertas" not in x for x in estados):
                raise RuntimeError(f"Ejecución incompleta con {procesos} procesos")
            huellas[str(procesos)] = {}
            for fila in seleccion:
                nombre = Path(fila["ruta_relativa"]).stem
                for carpeta in ("bases/etopen_cd", "RS5"):
                    log = resultados / "snort/logs" / carpeta / "Legitimo" / f"{nombre}.log"
                    huellas[str(procesos)][f"{carpeta}/{nombre}"] = sha256(log)
        if huellas["1"] != huellas["2"]:
            raise RuntimeError("Los logs normalizados cambian con el paralelismo")
        informe = {"base": base, "pcaps": len(seleccion), "tiempos_segundos": tiempos,
                   "alertas": sum(x["alertas"] for x in estados),
                   "logs_normalizados": "idénticos", "sha256_logs": huellas["1"]}
    args.salida.parent.mkdir(parents=True, exist_ok=True)
    args.salida.write_text(json.dumps(informe, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Ejecutor verificado: {informe['alertas']} alertas, logs idénticos: {args.salida}")


if __name__ == "__main__":
    main()
