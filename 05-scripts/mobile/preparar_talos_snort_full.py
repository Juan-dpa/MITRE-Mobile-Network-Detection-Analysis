"""Prepara Talos nativo para Snort, con reglas de texto, preprocesador y SO."""

import argparse
import json
import re
import tarfile
from pathlib import Path


INICIO = re.compile(r"^\s*(alert|drop|reject|log|pass|sdrop)\s+", re.IGNORECASE)
SID = re.compile(r"\bsid\s*:\s*(\d+)\s*;")
GID = re.compile(r"\bgid\s*:\s*(\d+)\s*;")
MENSAJE_RETIRADA = re.compile(r'\bmsg\s*:\s*"\s*DELETED\b')


def preparar(archivo, modo, plataforma, salida, so_dir):
    reglas = []
    vistos = set()
    conteo = {"rules": 0, "so_rules": 0, "preproc_rules": 0, "descomentadas": 0,
              "deleted_excluidas": 0, "deleted_mensaje_excluidas": 0,
              "duplicadas": 0, "sin_sid": 0, "so_binarios": 0}
    so_prefijo = f"so_rules/precompiled/{plataforma}/"
    with tarfile.open(archivo, "r:gz") as tar:
        for miembro in tar.getmembers():
            nombre = miembro.name.replace("\\", "/")
            if not miembro.isfile():
                continue
            if nombre.startswith(so_prefijo) and nombre.endswith(".so"):
                so_dir.mkdir(parents=True, exist_ok=True)
                destino = so_dir / Path(nombre).name
                destino.write_bytes(tar.extractfile(miembro).read())
                conteo["so_binarios"] += 1
                continue
            if not nombre.endswith(".rules"):
                continue
            grupo = nombre.split("/")[0]
            if grupo not in {"rules", "so_rules", "preproc_rules"}:
                continue
            for original in tar.extractfile(miembro).read().decode("utf-8", errors="replace").splitlines():
                linea = original.strip()
                activa = bool(INICIO.match(linea))
                descomentada = modo == "cd" and linea.startswith("#") and bool(INICIO.match(linea[1:].strip()))
                if not (activa or descomentada):
                    continue
                if Path(nombre).name.lower() == "deleted.rules":
                    conteo["deleted_excluidas"] += 1
                    continue
                if MENSAJE_RETIRADA.search(linea):
                    conteo["deleted_mensaje_excluidas"] += 1
                    continue
                if descomentada:
                    linea = linea[1:].strip()
                sid = SID.search(linea)
                if not sid:
                    conteo["sin_sid"] += 1
                    continue
                gid = GID.search(linea)
                clave = (gid.group(1) if gid else "1", sid.group(1))
                if clave in vistos:
                    conteo["duplicadas"] += 1
                    continue
                vistos.add(clave)
                reglas.append(linea)
                conteo[grupo] += 1
                if descomentada:
                    conteo["descomentadas"] += 1
    if not conteo["so_binarios"]:
        raise ValueError(f"No hay binarios SO para {plataforma}")
    salida.parent.mkdir(parents=True, exist_ok=True)
    salida.write_text("\n".join(reglas) + "\n", encoding="utf-8")
    conteo["total"] = len(reglas)
    return conteo


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archivo", type=Path, required=True)
    p.add_argument("--modo", choices=["base", "cd"], required=True)
    p.add_argument("--plataforma", required=True, help="Ruta interna tras so_rules/precompiled/, p. ej. Ubuntu-22-04/x86-64/2.9.20.0")
    p.add_argument("--salida", type=Path, required=True)
    p.add_argument("--so-dir", type=Path, required=True)
    p.add_argument("--reporte", type=Path, required=True)
    args = p.parse_args()
    conteo = preparar(args.archivo, args.modo, args.plataforma, args.salida, args.so_dir)
    args.reporte.parent.mkdir(parents=True, exist_ok=True)
    args.reporte.write_text(json.dumps({"modo": args.modo, "plataforma": args.plataforma, **conteo}, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(conteo))


if __name__ == "__main__":
    main()
