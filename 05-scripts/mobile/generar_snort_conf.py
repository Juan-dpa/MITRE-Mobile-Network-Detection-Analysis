"""Genera configuraciones Snort Mobile desde una plantilla común."""

import argparse
import json
import re
from pathlib import Path
from redes_mobile import HOME_NET, EXTERNAL_NET


PLANTILLA = "snort_mobile_base.conf"
INCLUDE_REGLAS = re.compile(r"^include\s+\$RULE_PATH/[^\s]+\.rules\s*$", re.MULTILINE)
HOME_NET_RE = re.compile(r"^ipvar\s+HOME_NET\s+.+$", re.MULTILINE)
EXTERNAL_NET_RE = re.compile(r"^ipvar\s+EXTERNAL_NET\s+.+$", re.MULTILINE)


def generar(plantilla, reglas, home_net, external_net, auxiliares, prefix, so_rules=None):
    necesarios = [plantilla, reglas, auxiliares / "classification.config", auxiliares / "reference.config",
                  auxiliares / "threshold.conf", auxiliares / "unicode.map",
                  prefix / "lib/snort_dynamicengine/libsf_engine.so", prefix / "lib/snort_dynamicpreprocessor"]
    if so_rules:
        necesarios.append(so_rules)
    if not all(p.exists() for p in necesarios):
        raise FileNotFoundError(f"Falta un archivo o directorio Snort: {[str(p) for p in necesarios if not p.exists()]}")
    texto = plantilla.read_text(encoding="utf-8", errors="replace")
    texto, sustituciones = INCLUDE_REGLAS.subn(f"include {reglas.resolve().as_posix()}", texto)
    if sustituciones != 1:
        raise ValueError(f"Se esperaba un include de reglas en {plantilla}; encontrados {sustituciones}")
    texto, sustituciones = HOME_NET_RE.subn(f"ipvar HOME_NET {home_net}", texto)
    if sustituciones != 1:
        raise ValueError(f"No se pudo fijar HOME_NET en {plantilla}")
    texto, sustituciones = EXTERNAL_NET_RE.subn(f"ipvar EXTERNAL_NET {external_net}", texto)
    if sustituciones != 1:
        raise ValueError(f"No se pudo fijar EXTERNAL_NET en {plantilla}")
    for nombre in ("classification.config", "reference.config", "threshold.conf"):
        texto, cambios = re.subn(rf"^include {re.escape(nombre)}$", f"include {(auxiliares / nombre).resolve().as_posix()}", texto, flags=re.MULTILINE)
        if cambios != 1:
            raise ValueError(f"No se encontró include {nombre} en {plantilla}")
    if "targeted-activity" not in (auxiliares / "classification.config").read_text(encoding="utf-8", errors="replace"):
        marcador = f"include {(auxiliares / 'classification.config').resolve().as_posix()}"
        texto = texto.replace(marcador, marcador + "\nconfig classification: targeted-activity,Targeted Malicious Activity,1", 1)
    texto, cambios = re.subn(r"iis_unicode_map\s+unicode\.map", f"iis_unicode_map {(auxiliares / 'unicode.map').resolve().as_posix()}", texto)
    if cambios != 1:
        raise ValueError(f"No se encontró unicode.map en {plantilla}")
    texto = re.sub(r"^dynamicpreprocessor directory .+$", f"dynamicpreprocessor directory {(prefix / 'lib/snort_dynamicpreprocessor').resolve().as_posix()}", texto, flags=re.MULTILINE)
    texto = re.sub(r"^dynamicengine .+$", f"dynamicengine {(prefix / 'lib/snort_dynamicengine/libsf_engine.so').resolve().as_posix()}", texto, flags=re.MULTILINE)
    deteccion = f"dynamicdetection directory {so_rules.resolve().as_posix()}" if so_rules else "# dynamicdetection: sin reglas SO para este experimento"
    texto, cambios = re.subn(r"^dynamicdetection directory .+$", deteccion, texto, flags=re.MULTILINE)
    if cambios != 1:
        raise ValueError(f"No se encontró dynamicdetection en {plantilla}")
    return texto


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plantillas", type=Path, required=True, help="Directorio con snort_mobile_base.conf")
    parser.add_argument("--reglas", type=Path, required=True, help="Carpeta de rulesets en la VM")
    parser.add_argument("--salida", type=Path, required=True, help="Directorio de configuraciones generado")
    parser.add_argument("--home-net", default=HOME_NET,
                        help="Redes de clientes Mobile; deben documentarse y compartirse entre Snort y Suricata")
    parser.add_argument("--external-net", default=EXTERNAL_NET)
    parser.add_argument("--snort-etc", type=Path, required=True, help="classification.config, reference.config, threshold.conf y unicode.map del Snort instalado")
    parser.add_argument("--snort-prefix", type=Path, required=True, help="Prefijo de instalación con lib/snort_dynamic*")
    parser.add_argument("--so-rules", type=Path, help="Directorio SO compatible con el sistema y Snort; solo si se ejecutan reglas SO")
    args = parser.parse_args()
    archivos = {
        "talos": args.reglas / "snort/talos/registered-full.rules",
        "talos_cd": args.reglas / "snort/talos/registered-full-cd.rules",
        "etopen": args.reglas / "snort/etopen/emerging-all.rules",
        "etopen_cd": args.reglas / "snort/etopen/emerging-all-cd.rules",
        "echap": args.reglas / "snort/echap/echap.rules",
    }
    args.salida.mkdir(parents=True, exist_ok=True)
    generadas = {}
    for nombre, fuente in archivos.items():
        destino = args.salida / f"snort_{nombre}.conf"
        if not fuente.is_file():
            destino.unlink(missing_ok=True)
            print(f"PENDIENTE {nombre}: {fuente}")
            continue
        if nombre.startswith("talos") and not args.so_rules:
            destino.unlink(missing_ok=True)
            raise ValueError("Talos nativo completo requiere --so-rules con binarios compatibles")
        texto = generar(args.plantillas / PLANTILLA, fuente, args.home_net, args.external_net, args.snort_etc, args.snort_prefix, args.so_rules if nombre.startswith("talos") else None)
        destino.write_text(texto, encoding="utf-8")
        generadas[nombre] = str(destino)
    (args.salida / "manifest.json").write_text(json.dumps(generadas, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Generadas {len(generadas)} configuraciones; validar todas con snort 2.9 -T")


if __name__ == "__main__":
    main()
