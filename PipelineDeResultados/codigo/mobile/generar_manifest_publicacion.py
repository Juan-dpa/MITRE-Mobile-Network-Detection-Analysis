"""Genera huellas de los artefactos publicados y de Talos conservado localmente."""

from __future__ import annotations

import csv
import hashlib
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
PIPELINE = ROOT / "PipelineDeResultados"
OUTPUT = PIPELINE / "inventario" / "artefactos_publicacion.csv"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def main() -> None:
    artifacts: dict[Path, tuple[str, str]] = {}

    for engine in ("snort", "suricata"):
        for path in (PIPELINE / "rulesets" / engine / "etopen").glob("*.rules"):
            artifacts[path] = ("lfs", "ET Open")
        for path in (PIPELINE / "rulesets" / engine / "etopen").glob("*.rules.tar.gz"):
            artifacts[path] = ("git", "ET Open")
        for path in (PIPELINE / "rulesets" / engine / "echap").glob("*.rules"):
            artifacts[path] = ("git", "Echap CC BY")

    for relative in (
        "rulesets/snort/talos/snortrules-snapshot-29200.tar.gz",
        "rulesets/snort/talos/registered-all.rules",
        "rulesets/suricata/talos/talos-candidato.rules",
        "rulesets/suricata/talos/talos-validado.rules",
    ):
        artifacts[PIPELINE / relative] = ("local-restricted", "Talos Registered")

    for path in (PIPELINE / "config" / "historica" / "matriz-20261206T134649Z").glob("*"):
        if path.is_file():
            artifacts[path] = ("git", "Configuración histórica")

    artifacts[PIPELINE / "resultados" / "matriz-20261206T134649Z" / "matriz-original.tar.gz"] = (
        "lfs", "Evidencia original",
    )
    artifacts[PIPELINE / "validacion" / "evidencia_validacion_2026.tar.gz"] = (
        "git", "Pruebas previas",
    )
    artifacts[ROOT / "Excel" / "Tablas 2, 3, 4, 5 MOBILE (con FG-PA).xlsx"] = (
        "git", "Libro histórico",
    )

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    with OUTPUT.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(("ruta", "bytes", "sha256", "publicacion", "origen"))
        for path, (publication, origin) in sorted(artifacts.items()):
            if not path.is_file():
                raise FileNotFoundError(path)
            writer.writerow(
                (path.relative_to(ROOT).as_posix(), path.stat().st_size, sha256(path), publication, origin)
            )


if __name__ == "__main__":
    main()
