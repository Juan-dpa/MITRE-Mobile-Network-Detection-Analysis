"""Genera huellas de los artefactos publicados y de Talos conservado localmente."""

from __future__ import annotations

import csv
import hashlib
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "02-analysis/metadata/inventario/artefactos_publicacion.csv"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def main() -> None:
    artifacts: dict[Path, tuple[str, str]] = {}

    for engine, directory in (("snort", "03-snort"), ("suricata", "04-suricata")):
        for path in (ROOT / directory / "rules/etopen").glob("*.rules"):
            artifacts[path] = ("lfs", "ET Open")
        for path in (ROOT / directory / "rules/etopen").glob("*.rules.tar.gz"):
            artifacts[path] = ("git", "ET Open")
        for path in (ROOT / directory / "rules/echap").glob("*.rules"):
            artifacts[path] = ("git", "Echap CC BY")

    for relative in (
        "03-snort/rules/talos/snortrules-snapshot-29200.tar.gz",
        "03-snort/rules/talos/registered-all.rules",
        "04-suricata/rules/talos/talos-candidato.rules",
        "04-suricata/rules/talos/talos-validado.rules",
    ):
        artifacts[ROOT / relative] = ("local-restricted", "Talos Registered")

    for engine in ("03-snort", "04-suricata"):
        for path in (ROOT / engine / "config/historica/matriz-20261206T134649Z").glob("*"):
            if path.is_file():
                artifacts[path] = ("git", "Configuración histórica")

    artifacts[ROOT / "02-analysis/01-logs/matriz-original.tar.gz"] = (
        "lfs", "Evidencia original",
    )
    artifacts[ROOT / "02-analysis/validacion/evidencia_validacion_2026.tar.gz"] = (
        "git", "Pruebas previas",
    )
    artifacts[ROOT / "Tablas 2, 3, 4, 5 MOBILE (con FG-PA).xlsx"] = (
        "git", "Libro Mobile de resultados",
    )
    artifacts[ROOT / "02-analysis/metadata/inventario/recuentos_ataques_pcap.csv"] = (
        "git", "Recuentos de mensajes e instancias por PCAP",
    )
    artifacts[ROOT / "02-analysis/metadata/inventario/README_RECUENTOS_ATAQUES.md"] = (
        "git", "Criterio y limites de los recuentos",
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
