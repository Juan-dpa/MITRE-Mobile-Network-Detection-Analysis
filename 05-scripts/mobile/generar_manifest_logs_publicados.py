"""Registra las huellas de los logs RS visibles en la estructura de publicación."""

import csv
import hashlib
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
LOGS = ROOT / "02-analysis/01-logs"
OUTPUT = LOGS / "sha256_logs.csv"


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def main():
    rows = []
    for kind, expected in (("attacks", 33), ("clear", 537)):
        for engine in ("snort", "suricata"):
            for number in range(1, 10):
                directory = LOGS / kind / engine / f"RS{number}"
                files = sorted(directory.glob("*.txt"))
                if len(files) != expected:
                    raise ValueError(f"{directory}: {len(files)} ficheros, se esperaban {expected}")
                for path in files:
                    rows.append((path.relative_to(ROOT).as_posix(), path.stat().st_size, sha256(path)))
    if len(rows) != 10260:
        raise ValueError(f"Se esperaban 10260 logs RS, encontrados {len(rows)}")
    with OUTPUT.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(("ruta", "bytes", "sha256"))
        writer.writerows(rows)
    print(f"logs={len(rows)} bytes={sum(row[1] for row in rows)}")


if __name__ == "__main__":
    main()
