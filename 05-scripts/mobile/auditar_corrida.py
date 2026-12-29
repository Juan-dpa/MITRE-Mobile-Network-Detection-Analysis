"""Audita en modo lectura la completitud de la matriz Mobile Snort/Suricata."""

import argparse
import csv
import json
from collections import Counter
from pathlib import Path

from matriz_wsl import BASES


def filas_csv(path):
    with path.open(newline="", encoding="utf-8") as archivo:
        return list(csv.DictReader(archivo))


def exigir(condicion, mensaje):
    if not condicion:
        raise ValueError(mensaje)


def auditar(resultados, inventario, mapa, motores=("snort", "suricata")):
    filas = filas_csv(inventario)
    recuento = Counter(x["tipo"] for x in filas)
    exigir(recuento["ataque"] == 33 and recuento["benigno"] > 0 and
           set(recuento) == {"benigno", "ataque"}, "Inventario de PCAPs inválido")
    total = sum(recuento.values())
    total_benignos = recuento["benigno"]
    ids = {x["pcap_id"] for x in filas}
    exigir(len(ids) == len(filas) == total, "IDs duplicados en el inventario")
    esperados = {
        "Legitimo": {Path(x["ruta_relativa"]).stem for x in filas if x["tipo"] == "benigno"},
        "Ataques": {Path(x["ruta_relativa"]).stem for x in filas if x["tipo"] == "ataque"},
    }
    exigir(len(esperados["Legitimo"]) == total_benignos and len(esperados["Ataques"]) == 33,
           "Nombres de PCAP duplicados por tipo")
    filas_mapa = len(filas_csv(mapa))
    rs = {f"RS{i}" for i in range(1, 10)}
    informes = {}
    for motor in motores:
        exigir(motor in {"snort", "suricata"}, f"Motor desconocido: {motor}")
        raiz = resultados / motor
        for base in BASES:
            carpeta = raiz / "ejecuciones" / base
            exigir((carpeta / "manifest.json").is_file(), f"Falta manifiesto: {motor}/{base}")
            estados = json.loads((carpeta / "resumen.json").read_text(encoding="utf-8"))
            exigir(len(estados) == total and {x["pcap_id"] for x in estados} == ids,
                   f"Resumen incompleto: {motor}/{base}")
            exigir(all(x["exit_code"] == 0 and "alertas" in x for x in estados),
                   f"Captura fallida o sin recuento: {motor}/{base}")
            for tipo, nombres in esperados.items():
                capturas = list((carpeta / tipo).glob("*/estado.json"))
                exigir(len(capturas) == len(nombres), f"Estados individuales incompletos: {motor}/{base}/{tipo}")
            validacion = json.loads((raiz / "validacion" / base / "estado.json").read_text(encoding="utf-8"))
            exigir(validacion["exit_code"] == 0 and
                   validacion["reglas_cargadas"] == validacion["reglas_esperadas"] and
                   not any(validacion["reglas_fallidas_o_omitidas"]),
                   f"Carga de reglas incompleta: {motor}/{base}")
        for nombre_rs in rs:
            for tipo, nombres in esperados.items():
                logs = list((raiz / "logs" / nombre_rs / tipo).glob("*.log"))
                exigir(len(logs) == len(nombres) and {p.stem for p in logs} == nombres,
                       f"Logs incompletos: {motor}/{nombre_rs}/{tipo}")
                for prefijo in ("CSV_", f"SIDs_{tipo}_"):
                    csv_path = raiz / "intermedios" / nombre_rs / tipo / f"{prefijo}{nombre_rs}.csv"
                    exigir(csv_path.is_file(), f"Falta CSV: {csv_path}")
                    contenido = filas_csv(csv_path)
                    if prefijo == "CSV_":
                        exigir(len(contenido) == len(nombres) and
                               {x["Nombre_PCAP"] for x in contenido} == nombres and
                               all(int(x["Alertas_Totales"]) >= 0 for x in contenido),
                               f"CSV por PCAP incompleto: {csv_path}")
        benignos = filas_csv(raiz / "intermedios/resumen_benigno.csv")
        exigir(len(benignos) == 9 and {x["ruleset"] for x in benignos} == rs and
               all(int(x["pcaps_procesados"]) == total_benignos for x in benignos),
               f"Resumen benigno inválido: {motor}")
        ataques = filas_csv(raiz / "intermedios/resumen_ataques_por_tecnica.csv")
        esperado_por_rs = filas_mapa * 4
        exigir(Counter(x["ruleset"] for x in ataques) == {r: esperado_por_rs for r in rs},
               f"Resumen de ataques incompleto: {motor}")
        informes[motor] = {"bases": 5, "pcaps_por_base": total, "ejecuciones": 5 * total,
                           "rulesets_resultado": 9, "logs_por_rs": total,
                           "benignos_agregados_por_rs": total_benignos, "filas_ataques": len(ataques)}
    return informes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    args = parser.parse_args()
    cfg = json.loads(args.config.read_text(encoding="utf-8"))
    informe = auditar(Path(cfg["resultados"]), Path(cfg["inventario"]),
                      Path(__file__).resolve().parents[2] / "02-analysis/metadata/inventario/mapa_ataques_tecnicas.csv")
    print(json.dumps(informe, ensure_ascii=False, indent=2))
    print("AUDITORIA_OK")


if __name__ == "__main__":
    main()
