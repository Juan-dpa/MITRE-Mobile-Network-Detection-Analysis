"""Corrige AQ32:AQ34 tras contar conversaciones SCTP en los PCAPs SS7.

Verificación: tshark -r <PCAP> -q -z conv,sctp. ATI=2, PSI=2, SMS=5.
Solo modifica el XML de la hoja de ataques Snort; Suricata enlaza esa hoja.
"""

import argparse
import json
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

from actualizar_excel_mobile import Q, celda, escribir, hoja, rutas_hojas, serializar_hoja


CONVERSACIONES = {32: 2, 33: 2, 34: 5}


def corregir(entrada, salida):
    if entrada.resolve() == salida.resolve():
        raise ValueError("La entrada y la salida deben ser distintas")
    with zipfile.ZipFile(entrada) as origen:
        ruta = rutas_hojas(origen)["(A) Ataques"]
        root = hoja(origen, ruta)
        for fila, recuento in CONVERSACIONES.items():
            ref = f"AQ{fila}"
            valor = celda(root, ref).find(Q("v"))
            if valor is None or valor.text != "1":
                raise ValueError(f"El valor previo de {ref} dejó de ser 1")
            escribir(root, ref, recuento)
        contenido = serializar_hoja(root)
        salida.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(salida, "w") as destino:
            for item in origen.infolist():
                destino.writestr(item, contenido if item.filename == ruta else origen.read(item.filename))
    return {f"AQ{fila}": valor for fila, valor in CONVERSACIONES.items()}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--entrada", type=Path, required=True)
    p.add_argument("--salida", type=Path, required=True)
    args = p.parse_args()
    print(json.dumps(corregir(args.entrada, args.salida)))


if __name__ == "__main__":
    main()
