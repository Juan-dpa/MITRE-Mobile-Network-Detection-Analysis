"""Adapta alertas Suricata y SIDs Echap al formato fast del pipeline Mobile."""

import csv
import json
import re
from pathlib import Path


SID_FAST = re.compile(r"(\[\d+:)(\d+)(:\d+\])")


def cargar_mapa(ruta):
    if not ruta:
        return {}
    with Path(ruta).open(newline="", encoding="utf-8") as f:
        return {row["sid_snort"]: row["sid_echap"] for row in csv.DictReader(f)}


def normalizar_snort(origen, destino, mapa=None):
    mapa = mapa or {}
    with Path(origen).open(encoding="utf-8", errors="replace") as entrada, Path(destino).open("w", encoding="utf-8") as salida:
        for linea in entrada:
            salida.write(SID_FAST.sub(lambda m: m.group(1) + mapa.get(m.group(2), m.group(2)) + m.group(3), linea, count=1))


def extremo(ip, puerto):
    if not ip:
        return "desconocido"
    if puerto is None:
        return str(ip)
    return f"[{ip}]:{puerto}" if ":" in str(ip) else f"{ip}:{puerto}"


def convertir_eve(origen, destino):
    alertas = 0
    with Path(origen).open(encoding="utf-8") as entrada, Path(destino).open("w", encoding="utf-8") as salida:
        for linea in entrada:
            evento = json.loads(linea)
            if evento.get("event_type") != "alert":
                continue
            alerta = evento["alert"]
            sid = int(alerta["signature_id"])
            rev = int(alerta.get("rev", 1))
            gid = int(alerta.get("gid", 1))
            prioridad = int(alerta.get("severity", 4))
            mensaje = str(alerta.get("signature", "")).replace("\n", " ").replace("[**]", "")
            protocolo = str(evento.get("proto", "IP")).upper()
            src = extremo(evento.get("src_ip"), evento.get("src_port"))
            dst = extremo(evento.get("dest_ip"), evento.get("dest_port"))
            fecha = evento.get("timestamp", "")
            salida.write(
                f"{fecha}  [**] [{gid}:{sid}:{rev}] {mensaje} [**] "
                f"[Priority: {prioridad}] {{{protocolo}}} {src} -> {dst}\n"
            )
            alertas += 1
    return alertas
