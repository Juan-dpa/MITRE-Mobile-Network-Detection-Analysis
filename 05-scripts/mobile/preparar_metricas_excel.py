"""Deriva métricas de los logs completos para el Excel Mobile, sin editarlo."""

import argparse
import csv
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

from auditar_corrida import auditar, filas_csv


SID = re.compile(r"\[\*\*\]\s+\[(\d+:\d+):\d+\]")
PRIORIDAD = re.compile(r"\[Priority:\s*(\d+)\]", re.IGNORECASE)
FLUJO = re.compile(r"\{(.*?)\}\s+(\S+)\s+->\s+(\S+)")
PRIORIDADES = (1, 2, 3, 4)


class Metricas:
    def __init__(self):
        self.alertas = 0
        self.sids = Counter()
        self.flujos = set()
        self.sid_flujo = set()

    def agregar(self, sid, flujo):
        self.alertas += 1
        self.sids[sid] += 1
        self.flujos.add(flujo)
        self.sid_flujo.add((flujo, sid))

    def serializar(self):
        return {"alertas": self.alertas,
                "sids": sorted(self.sids.items(), key=lambda x: (-x[1], *map(int, x[0].split(":")))),
                "numero_sids": len(self.sids), "flujos_alertados": len(self.flujos),
                "alertas_distintas_por_flujo": len(self.sid_flujo)}


def contenedores():
    return {"any": Metricas(), **{str(p): Metricas() for p in PRIORIDADES}}


def procesar_log(log, exactos, acumulados):
    with log.open(encoding="utf-8", errors="replace") as archivo:
        for linea in archivo:
            sid = SID.search(linea)
            prioridad = PRIORIDAD.search(linea)
            if not (sid and prioridad):
                continue
            numero = int(prioridad.group(1))
            if numero not in PRIORIDADES:
                raise ValueError(f"Prioridad fuera de 1–4 en {log}: {numero}")
            match = FLUJO.search(linea)
            if match:
                extremos = tuple(sorted((match.group(2), match.group(3))))
                flujo = (log.stem, match.group(1).strip(), *extremos)
            else:
                flujo = (log.stem, linea.strip())
            exactos["any"].agregar(sid.group(1), flujo)
            exactos[str(numero)].agregar(sid.group(1), flujo)
            for limite in PRIORIDADES:
                if numero <= limite:
                    acumulados[str(limite)].agregar(sid.group(1), flujo)


def verificar_benigno(metricas, csv_path):
    esperado = {x["ruleset"]: x for x in filas_csv(csv_path)}
    for rs, datos in metricas.items():
        actual = datos["any"]
        fila = esperado[rs]
        for clave in ("alertas", "sids_unicos", "flujos_alertados", "alertas_distintas_por_flujo"):
            valor = actual["numero_sids"] if clave == "sids_unicos" else actual[clave]
            if valor != int(fila[clave]):
                raise ValueError(f"Discrepancia benigno {rs}/{clave}: {valor} != {fila[clave]}")


def verificar_ataques(metricas, csv_path):
    for fila in filas_csv(csv_path):
        pcap = Path(fila["pcap"]).stem
        datos = metricas[fila["ruleset"]][pcap]["acumulados"][fila["prioridad_max"]]
        for clave in ("alertas", "sids_unicos", "flujos_alertados", "alertas_distintas_por_flujo"):
            valor = datos["numero_sids"] if clave == "sids_unicos" else datos[clave]
            if valor != int(fila[clave]):
                raise ValueError(f"Discrepancia ataque {fila['ruleset']}/{pcap}/{clave}: {valor} != {fila[clave]}")


def validar_niveles(nombre, exactos, acumulados):
    """Comprueba la partición de alertas y la monotonía de los cuatro umbrales."""
    campos = ("alertas", "numero_sids", "flujos_alertados", "alertas_distintas_por_flujo")
    for etiqueta, grupos in (("exactos", exactos), ("acumulados", acumulados)):
        for nivel, medida in grupos.items():
            if medida["numero_sids"] != len(medida["sids"]):
                raise ValueError(f"{nombre}/{etiqueta}/{nivel}: número de firmas incoherente")
            if sum(n for _, n in medida["sids"]) != medida["alertas"]:
                raise ValueError(f"{nombre}/{etiqueta}/{nivel}: suma de firmas distinta de alertas")
            if not (0 <= medida["flujos_alertados"] <= medida["alertas_distintas_por_flujo"] <= medida["alertas"]):
                raise ValueError(f"{nombre}/{etiqueta}/{nivel}: alertas y flujos incoherentes")
    if sum(exactos[str(p)]["alertas"] for p in PRIORIDADES) != exactos["any"]["alertas"]:
        raise ValueError(f"{nombre}: las alertas por prioridad no suman el total")
    anterior = None
    for limite in PRIORIDADES:
        actual = acumulados[str(limite)]
        esperado = sum(exactos[str(p)]["alertas"] for p in PRIORIDADES if p <= limite)
        if actual["alertas"] != esperado:
            raise ValueError(f"{nombre}: acumulado hasta prioridad {limite} incorrecto")
        for campo in campos:
            if actual[campo] > exactos["any"][campo]:
                raise ValueError(f"{nombre}: prioridad {limite} supera el total en {campo}")
            if anterior is not None and actual[campo] < anterior[campo]:
                raise ValueError(f"{nombre}: prioridad {limite} disminuye en {campo}")
        anterior = actual


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def preparar(config, motores=("snort", "suricata")):
    raiz = Path(config["resultados"])
    inventario = Path(config["inventario"])
    mapa = Path(__file__).resolve().parents[2] / "02-analysis/metadata/inventario/mapa_ataques_tecnicas.csv"
    denominador = Path(__file__).resolve().parents[2] / "02-analysis/metadata/inventario/denominador_benigno.json"
    auditar(raiz, inventario, mapa, motores=motores)
    rows = filas_csv(inventario)
    nombres = {tipo: {Path(x["ruta_relativa"]).stem for x in rows if x["tipo"] == etiqueta}
               for tipo, etiqueta in (("Legitimo", "benigno"), ("Ataques", "ataque"))}
    volumen = json.loads(denominador.read_text(encoding="utf-8"))
    if len(nombres["Legitimo"]) != volumen["pcaps_benignos"]:
        raise ValueError("El número de PCAPs benignos difiere del denominador auditado")
    salida = {"fuente": {"inventario_sha256": sha256(inventario), "mapa_sha256": sha256(mapa),
                         "resultados": str(raiz), "flujos_benignos": volumen["flujos_benignos"]}, "motores": {}}
    for motor in motores:
        informes = {}
        for n in range(1, 10):
            rs = f"RS{n}"
            benignos = contenedores()
            benignos_acum = {str(p): Metricas() for p in PRIORIDADES}
            for nombre in sorted(nombres["Legitimo"]):
                procesar_log(raiz / motor / "logs" / rs / "Legitimo" / f"{nombre}.log", benignos, benignos_acum)
            validar_niveles(f"{motor}/{rs}/benigno",
                           {k: v.serializar() for k, v in benignos.items()},
                           {k: v.serializar() for k, v in benignos_acum.items()})
            ataques = {}
            for nombre in sorted(nombres["Ataques"]):
                exactos = contenedores()
                acumulados = {str(p): Metricas() for p in PRIORIDADES}
                procesar_log(raiz / motor / "logs" / rs / "Ataques" / f"{nombre}.log", exactos, acumulados)
                validar_niveles(f"{motor}/{rs}/{nombre}",
                               {k: v.serializar() for k, v in exactos.items()},
                               {k: v.serializar() for k, v in acumulados.items()})
                ataques[nombre] = {"exactos": {k: v.serializar() for k, v in exactos.items()},
                                   "acumulados": {k: v.serializar() for k, v in acumulados.items()}}
            informes[rs] = {"benigno": {k: v.serializar() for k, v in benignos.items()},
                            "benigno_acumulado": {k: v.serializar() for k, v in benignos_acum.items()},
                            "ataques": ataques,
                            "capturas_ataque_con_alertas": sum(x["exactos"]["any"]["alertas"] > 0 for x in ataques.values())}
        verificar_benigno({rs: x["benigno"] for rs, x in informes.items()},
                         raiz / motor / "intermedios/resumen_benigno.csv")
        verificar_ataques({rs: x["ataques"] for rs, x in informes.items()},
                         raiz / motor / "intermedios/resumen_ataques_por_tecnica.csv")
        salida["motores"][motor] = informes
    return salida


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--salida", type=Path, required=True)
    parser.add_argument("--motor", choices=("snort", "suricata", "ambos"), default="snort")
    args = parser.parse_args()
    motores = ("snort", "suricata") if args.motor == "ambos" else (args.motor,)
    datos = preparar(json.loads(args.config.read_text(encoding="utf-8")), motores=motores)
    args.salida.parent.mkdir(parents=True, exist_ok=True)
    args.salida.write_text(json.dumps(datos, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    for motor, rulesets in datos["motores"].items():
        for rs, x in rulesets.items():
            print(motor, rs, "ataques_con_alertas", x["capturas_ataque_con_alertas"],
                  "de 33; benigno", x["benigno"]["any"]["alertas"], "alertas en",
                  x["benigno"]["any"]["flujos_alertados"], "flujos")
    print(f"Métricas verificadas: {args.salida}")


if __name__ == "__main__":
    main()
