"""Fija HOME_NET y EXTERNAL_NET de Suricata igual que en Snort Mobile."""

import argparse
import re
from pathlib import Path

from redes_mobile import HOME_NET, EXTERNAL_NET


def generar(origen, home_net=HOME_NET, external_net=EXTERNAL_NET):
    texto = origen.read_text(encoding="utf-8", errors="replace")
    for nombre, valor in (("HOME_NET", home_net), ("EXTERNAL_NET", external_net)):
        patron = rf"^([ \t]+){nombre}:[^\n]*$"
        texto, cambios = re.subn(patron, lambda m: f'{m.group(1)}{nombre}: "{valor}"', texto, count=1, flags=re.MULTILINE)
        if cambios != 1:
            raise ValueError(f"No se encontró {nombre} activo en {origen}")
    return texto


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--origen", type=Path, required=True)
    p.add_argument("--salida", type=Path, required=True)
    p.add_argument("--home-net", default=HOME_NET)
    p.add_argument("--external-net", default=EXTERNAL_NET)
    args = p.parse_args()
    args.salida.parent.mkdir(parents=True, exist_ok=True)
    args.salida.write_text(generar(args.origen, args.home_net, args.external_net), encoding="utf-8")
    print(f"Configuración Suricata Mobile: {args.salida}")


if __name__ == "__main__":
    main()
