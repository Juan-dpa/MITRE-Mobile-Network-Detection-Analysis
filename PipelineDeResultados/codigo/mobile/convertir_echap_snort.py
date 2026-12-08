"""Convierte el subconjunto DNS/IP de Echap a reglas Snort 2.9.

Las reglas DNS inspeccionan el QNAME codificado en el paquete. Se generan
variantes UDP y TCP con SIDs distintos; el mapa permite devolver ambos al
SID Echap original antes de usar los procesadores de métricas heredados.
"""

import argparse
import csv
import re
from pathlib import Path


REGLA = re.compile(r"^alert\s+(dns|ip)\s+.*?\(.*?sid:(\d+);\s+rev:(\d+);\s*\)$")
DOMINIO = re.compile(r'content:"([^";]+)"')
MENSAJE = re.compile(r'msg:"([^"]+)"')
CLASE = re.compile(r'classtype:([^;]+)')
REFERENCIA = re.compile(r'reference:([^;]+)')
BASE_TCP = 10_000_000


def qname(dominio):
    etiquetas = dominio.rstrip(".").split(".")
    if not etiquetas or any(not x or len(x.encode("ascii")) > 63 for x in etiquetas):
        raise ValueError(f"Dominio DNS inválido: {dominio}")
    if sum(len(x) + 1 for x in etiquetas) + 1 > 255:
        raise ValueError(f"QNAME demasiado largo: {dominio}")
    partes = []
    for etiqueta in etiquetas:
        partes.extend((f"|{len(etiqueta):02X}|", etiqueta.replace("|", "|7C|")))
    partes.append("|00|")
    return "".join(partes)


def traducir(linea):
    match = REGLA.match(linea)
    if not match:
        raise ValueError("Sintaxis de regla no reconocida")
    tipo, sid, rev = match.groups()
    if tipo == "ip":
        if any(x in linea for x in ("dns.query;", "endswith;", "fast_pattern;")):
            raise ValueError("Regla IP con palabras clave inesperadas")
        return [(linea, sid, "ip")]

    dominio_match = DOMINIO.search(linea)
    msg = MENSAJE.search(linea)
    clase = CLASE.search(linea)
    referencia = REFERENCIA.search(linea)
    if not all((dominio_match, msg, clase, referencia)):
        raise ValueError("Falta un campo DNS necesario")
    dominio = dominio_match.group(1)
    # El generador Echap usa depth igual a la longitud del dominio y endswith.
    # No se hacen sustituciones genéricas de palabras clave Suricata.
    if f"depth:{len(dominio)};" not in linea or "dns.query;" not in linea or "endswith;" not in linea:
        raise ValueError("Regla DNS distinta del patrón Echap conocido")
    patron = qname(dominio)
    extra = f"reference:{referencia.group(1)}; classtype:{clase.group(1)};"
    salidas = []
    for protocolo, sid_nuevo, offset in (("udp", int(sid), 12), ("tcp", int(sid) + BASE_TCP, 14)):
        regla = (
            f'alert {protocolo} $HOME_NET any -> any 53 '
            f'(msg:"{msg.group(1)}"; content:"{patron}"; offset:{offset}; depth:{len(dominio.rstrip(".")) + 2}; nocase; '
            f'{extra} sid:{sid_nuevo}; rev:{rev};)'
        )
        salidas.append((regla, sid, protocolo))
    return salidas


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--entrada", type=Path, required=True)
    parser.add_argument("--salida", type=Path, required=True)
    parser.add_argument("--mapa", type=Path, required=True)
    args = parser.parse_args()
    reglas, mapa, rechazadas, sids = [], [], [], set()
    for numero, original in enumerate(args.entrada.read_text(encoding="utf-8").splitlines(), 1):
        linea = original.strip()
        if not linea or linea.startswith("#"):
            continue
        try:
            convertidas = traducir(linea)
            for regla, sid_original, protocolo in convertidas:
                sid_nuevo = int(re.search(r"sid:(\d+);", regla).group(1))
                if sid_nuevo in sids:
                    raise ValueError(f"SID duplicado: {sid_nuevo}")
                sids.add(sid_nuevo)
                reglas.append(regla)
                mapa.append((sid_nuevo, sid_original, protocolo, numero))
        except ValueError as error:
            rechazadas.append((numero, str(error), linea))
    args.salida.parent.mkdir(parents=True, exist_ok=True)
    args.mapa.parent.mkdir(parents=True, exist_ok=True)
    args.salida.write_text("\n".join(reglas) + "\n", encoding="utf-8")
    with args.mapa.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["sid_snort", "sid_echap", "protocolo", "linea_origen"])
        w.writerows(mapa)
    if rechazadas:
        ruta = args.mapa.with_name(args.mapa.stem + "_rechazadas.csv")
        with ruta.open("w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["linea", "motivo", "regla"])
            w.writerows(rechazadas)
        raise SystemExit(f"{len(rechazadas)} reglas no traducidas; revisión en {ruta}")
    print(f"{len(mapa)} reglas Snort generadas desde {len(set(x[1] for x in mapa))} reglas Echap; mapa: {args.mapa}")


if __name__ == "__main__":
    main()
