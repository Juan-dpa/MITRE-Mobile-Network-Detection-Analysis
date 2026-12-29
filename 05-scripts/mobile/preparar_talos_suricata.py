"""Extrae reglas Talos de texto para probarlas en Suricata.

No convierte SO rules ni reglas de preprocesador. La salida es candidata: solo
la validación con Suricata -T permite saber qué reglas cargan realmente.
"""

import argparse
import json
import re
import tarfile
from pathlib import Path


INICIO = re.compile(r"^\s*(alert|drop|reject|log|pass|sdrop)\s+", re.IGNORECASE)
SID = re.compile(r"\bsid\s*:\s*(\d+)\s*;")
MENSAJE_RETIRADA = re.compile(r'\bmsg\s*:\s*"\s*DELETED\b')


def extraer(archivo, modo):
    reglas = []
    sids = set()
    informe = {"modo": modo, "archivos_texto": 0, "reglas_activas": 0, "reglas_descomentadas": 0,
               "reglas_so_excluidas": 0, "reglas_preproc_excluidas": 0, "duplicadas": 0,
               "sin_sid": 0, "deleted_excluidas": 0, "deleted_mensaje_excluidas": 0}
    with tarfile.open(archivo, "r:gz") as tar:
        for miembro in tar.getmembers():
            if not miembro.isfile() or not miembro.name.endswith(".rules"):
                continue
            nombre = miembro.name.replace("\\", "/")
            partes = nombre.split("/")
            grupo = next((x for x in partes if x in {"rules", "so_rules", "preproc_rules"}), None)
            if grupo not in {"rules", "so_rules", "preproc_rules"}:
                continue
            texto = tar.extractfile(miembro).read().decode("utf-8", errors="replace")
            candidatas = []
            for linea in texto.splitlines():
                limpia = linea.strip()
                if INICIO.match(limpia):
                    candidatas.append((limpia, False))
                elif modo == "cd" and limpia.startswith("#") and INICIO.match(limpia[1:].strip()):
                    candidatas.append((limpia[1:].strip(), True))
            if grupo == "so_rules":
                informe["reglas_so_excluidas"] += len(candidatas)
                continue
            if grupo == "preproc_rules":
                informe["reglas_preproc_excluidas"] += len(candidatas)
                continue
            if Path(nombre).name.lower() == "deleted.rules":
                informe["deleted_excluidas"] += len(candidatas)
                continue
            informe["archivos_texto"] += 1
            for regla, descomentada in candidatas:
                if MENSAJE_RETIRADA.search(regla):
                    informe["deleted_mensaje_excluidas"] += 1
                    continue
                sid = SID.search(regla)
                if not sid:
                    informe["sin_sid"] += 1
                    continue
                if sid.group(1) in sids:
                    informe["duplicadas"] += 1
                    continue
                sids.add(sid.group(1))
                reglas.append(regla)
                informe["reglas_descomentadas" if descomentada else "reglas_activas"] += 1
    informe["reglas_candidatas"] = len(reglas)
    return reglas, informe


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archivo", type=Path, required=True, help="snortrules-snapshot-29200.tar.gz")
    parser.add_argument("--modo", choices=["base", "cd"], required=True)
    parser.add_argument("--salida", type=Path, required=True)
    parser.add_argument("--reporte", type=Path, required=True)
    args = parser.parse_args()
    if not args.archivo.is_file():
        parser.error(f"Falta {args.archivo}")
    reglas, informe = extraer(args.archivo, args.modo)
    if not reglas:
        raise SystemExit("El paquete no contiene reglas de texto Talos")
    args.salida.parent.mkdir(parents=True, exist_ok=True)
    args.reporte.parent.mkdir(parents=True, exist_ok=True)
    args.salida.write_text("\n".join(reglas) + "\n", encoding="utf-8")
    args.reporte.write_text(json.dumps(informe, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(informe, ensure_ascii=False))


if __name__ == "__main__":
    main()
