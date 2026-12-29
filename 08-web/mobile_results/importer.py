"""Importa un catálogo o un informe auditado de la matriz Mobile a SQLite.

No lee el Excel en tiempo de ejecución. El informe de resultados debe proceder
de `preparar_metricas_excel.py` y conservar accesibles sus logs y estados.
"""

import argparse
import csv
import hashlib
import json
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

try:
    from .storage import Database
except ImportError:  # Ejecución directa como script desde la raíz del repositorio.
    from storage import Database


REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_INVENTORY = REPO_ROOT / "02-analysis/metadata/inventario/pcaps.csv"
DEFAULT_MAP = REPO_ROOT / "02-analysis/metadata/inventario/mapa_ataques_tecnicas.csv"
DEFAULT_DENOMINATOR = REPO_ROOT / "02-analysis/metadata/inventario/denominador_benigno.json"
DEFAULT_RULESETS = REPO_ROOT / "05-scripts/config/rulesets.json"
DEFAULT_CAPTURE_HASHES = REPO_ROOT / "01-traffic/attacks/mapa_nombres_pcapng.csv"
PRIORITIES = ("1", "2", "3", "4")
METRIC_KEYS = ("alertas", "alertas_distintas_por_flujo", "numero_sids", "flujos_alertados", "sids")
SHA256 = re.compile(r"[0-9a-fA-F]{64}\Z")


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_csv(path, required):
    with Path(path).open(newline="", encoding="utf-8-sig") as source:
        reader = csv.DictReader(source)
        if not required <= set(reader.fieldnames or ()):
            raise ValueError(f"Columnas ausentes en {path}: {sorted(required - set(reader.fieldnames or ()))}")
        return list(reader)


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def metric_row(value, where):
    if not isinstance(value, dict) or set(value) != set(METRIC_KEYS):
        raise ValueError(f"Métricas incompletas en {where}")
    fields = {key: value[key] for key in METRIC_KEYS if key != "sids"}
    if any(type(number) is not int or number < 0 for number in fields.values()):
        raise ValueError(f"Recuento inválido en {where}")
    sids = value["sids"]
    if not isinstance(sids, list) or any(
        not isinstance(item, list) or len(item) != 2 or not isinstance(item[0], str)
        or not re.fullmatch(r"\d+:\d+", item[0])
        or type(item[1]) is not int or item[1] <= 0 for item in sids
    ):
        raise ValueError(f"Lista GID:SID inválida en {where}")
    if len({item[0] for item in sids}) != len(sids):
        raise ValueError(f"Firmas repetidas en {where}")
    if sum(item[1] for item in sids) != fields["alertas"] or len(sids) != fields["numero_sids"]:
        raise ValueError(f"Alertas o firmas incoherentes en {where}")
    if not (fields["flujos_alertados"] <= fields["alertas_distintas_por_flujo"] <= fields["alertas"]):
        raise ValueError(f"Flujos y alertas incoherentes en {where}")
    return value


def validate_levels(exact, cumulative, where):
    if set(exact) != {"any", *PRIORITIES} or set(cumulative) != set(PRIORITIES):
        raise ValueError(f"Niveles incompletos en {where}")
    for level, value in (*exact.items(), *cumulative.items()):
        metric_row(value, f"{where}/{level}")
    if sum(exact[p]["alertas"] for p in PRIORITIES) != exact["any"]["alertas"]:
        raise ValueError(f"Las prioridades no suman el total en {where}")
    previous = None
    for level in PRIORITIES:
        current = cumulative[level]
        if current["alertas"] != sum(exact[p]["alertas"] for p in PRIORITIES if p <= level):
            raise ValueError(f"Acumulado incorrecto en {where}/{level}")
        for field in METRIC_KEYS[:-1]:
            if current[field] > exact["any"][field] or (
                previous is not None and current[field] < previous[field]
            ):
                raise ValueError(f"Umbrales no monótonos en {where}/{field}")
        previous = current


class RunImporter:
    """Valida fuentes y añade una corrida atómica, sin sobrescribir datos previos."""

    def __init__(self, database, inventory, mapping, denominator, rulesets,
                 capture_hashes=None, editorial=None):
        self.database = database if isinstance(database, Database) else Database(database)
        self.paths = {
            "inventory": Path(inventory), "map": Path(mapping),
            "denominator": Path(denominator), "rulesets": Path(rulesets),
        }
        if capture_hashes is not None:
            self.paths["capture_hashes"] = Path(capture_hashes)
        if editorial is not None:
            self.paths["editorial"] = Path(editorial)

    def _catalog(self):
        inventory = read_csv(self.paths["inventory"],
                             {"tipo", "categoria", "pcap_id", "ruta_relativa", "bytes"})
        mapping = read_csv(self.paths["map"],
                           {"pcap", "tecnica", "tecnica_efectiva"})
        denominator = read_json(self.paths["denominator"])
        ruleset_config = read_json(self.paths["rulesets"])
        if not inventory or {row["tipo"] for row in inventory} != {"ataque", "benigno"}:
            raise ValueError("El inventario debe contener ataque y benigno")
        ids = [row["pcap_id"] for row in inventory]
        stems = [(row["tipo"], Path(row["ruta_relativa"]).stem) for row in inventory]
        if len(set(ids)) != len(ids) or len(set(stems)) != len(stems):
            raise ValueError("PCAP o nombre base duplicado en el inventario")
        for row in inventory:
            if row["tipo"] not in {"ataque", "benigno"} or int(row["bytes"]) < 0:
                raise ValueError(f"PCAP inválido: {row}")
            if Path(row["ruta_relativa"]).is_absolute() or ".." in Path(row["ruta_relativa"]).parts:
                raise ValueError("El inventario requiere rutas relativas seguras")
            if row["pcap_id"] != str(Path(row["ruta_relativa"]).with_suffix("" )).replace("\\", "/"):
                raise ValueError(f"ID y ruta no coinciden: {row['pcap_id']}")
        attacks = {Path(row["ruta_relativa"]).name for row in inventory if row["tipo"] == "ataque"}
        benign_count = sum(row["tipo"] == "benigno" for row in inventory)
        if int(denominator["pcaps_benignos"]) != benign_count or int(denominator["flujos_benignos"]) <= 0:
            raise ValueError("El denominador benigno no coincide con el inventario")
        if len(mapping) != len(attacks) or {row["pcap"] for row in mapping} != attacks:
            raise ValueError("El mapa de técnicas no cubre exactamente los ataques")
        if set(ruleset_config) - {"descripcion"} != {f"RS{i}" for i in range(1, 10)}:
            raise ValueError("El catálogo RS1–RS9 está incompleto")
        if any(not isinstance(ruleset_config[f"RS{i}"], list) for i in range(1, 10)):
            raise ValueError("Miembros de ruleset inválidos")

        hashes = {}
        if "capture_hashes" in self.paths:
            rows = read_csv(self.paths["capture_hashes"], {"nombre_final", "sha256_final"})
            hashes = {row["nombre_final"]: row["sha256_final"].lower() for row in rows}
            if (len(hashes) != len(rows) or set(hashes) != attacks
                    or any(not SHA256.fullmatch(value) for value in hashes.values())):
                raise ValueError("Los hashes de PCAP no cubren exactamente las capturas de ataque")
        editorial = {"captures": [], "techniques": [], "rulesets": []}
        if "editorial" in self.paths:
            editorial = read_json(self.paths["editorial"])
            if editorial.get("schema_version") != 1:
                raise ValueError("Versión de catálogo editorial no compatible")
            listed = [entry["pcap_name"] for entry in editorial["captures"]]
            if len(set(listed)) != len(listed) or set(listed) != attacks:
                raise ValueError("El catálogo editorial no cubre exactamente los PCAP de ataque")
        return inventory, mapping, denominator, ruleset_config, hashes, editorial

    def import_run(self, label, report=None, audit_source=True):
        inventory, mapping, denominator, rule_config, hashes, editorial = self._catalog()
        source_paths = dict(self.paths)
        data = None
        motors = []
        results_root = None
        if report is not None:
            source_paths["report"] = Path(report)
            data = read_json(report)
            self._validate_report(data, inventory, mapping, denominator, rule_config)
            motors = sorted(data["motores"])
            results_root = Path(data["fuente"]["resultados"])
            if audit_source:
                self._audit_original_files(results_root, motors)
        source_hashes = {kind: sha256(path) for kind, path in source_paths.items()}
        fingerprint = hashlib.sha256(json.dumps(
            {"kind": "results" if data else "catalog", "sources": source_hashes},
            sort_keys=True, separators=(",", ":"),
        ).encode("utf-8")).hexdigest()
        run_id = fingerprint[:24]
        self.database.initialize()
        with self.database.connect() as connection:
            existing = connection.execute("SELECT id FROM runs WHERE source_fingerprint = ?", (fingerprint,)).fetchone()
            if existing:
                return existing["id"]
            connection.execute(
                "INSERT INTO runs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (run_id, label, "results" if data else "catalog",
                 "report_validated" if data else "catalog", datetime.now(timezone.utc).isoformat(),
                 fingerprint, str(results_root) if results_root else None,
                 sum(row["tipo"] == "ataque" for row in inventory),
                 int(denominator["pcaps_benignos"]), int(denominator["flujos_benignos"]),
                 json.dumps(motors)),
            )
            connection.executemany(
                "INSERT INTO sources VALUES (?, ?, ?, ?)",
                ((run_id, kind, str(path), source_hashes[kind]) for kind, path in source_paths.items()),
            )
            editorial_by_pcap = {entry["pcap_name"]: entry for entry in editorial["captures"]}
            for row in inventory:
                pcap_name = Path(row["ruta_relativa"]).name
                connection.execute(
                    "INSERT INTO captures VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (run_id, row["pcap_id"], row["tipo"], row["categoria"],
                     row["ruta_relativa"], pcap_name, Path(pcap_name).stem,
                     int(row["bytes"]), hashes.get(pcap_name),
                     json.dumps(editorial_by_pcap.get(pcap_name, {}), ensure_ascii=False)),
                )
            map_by_name = {row["pcap"]: row for row in mapping}
            for row in inventory:
                if row["tipo"] != "ataque":
                    continue
                name = Path(row["ruta_relativa"]).name
                mapped = map_by_name[name]
                editor = editorial_by_pcap.get(name, {})
                principal = editor.get("main_technique") or mapped["tecnica_efectiva"]
                if principal != mapped["tecnica_efectiva"]:
                    raise ValueError(f"Técnica principal editorial distinta del mapa: {name}")
                connection.execute("INSERT INTO capture_techniques VALUES (?, ?, ?, ?)",
                                   (run_id, row["pcap_id"], principal, "principal"))
                for technique in editor.get("collateral_techniques", []):
                    connection.execute("INSERT INTO capture_techniques VALUES (?, ?, ?, ?)",
                                       (run_id, row["pcap_id"], technique, "colateral"))
            techniques = {entry.get("id"): entry for entry in editorial["techniques"]
                          if isinstance(entry, dict) and entry.get("id")}
            for row in mapping:
                techniques.setdefault(row["tecnica_efectiva"], {})
            for entry in editorial["captures"]:
                for technique in entry.get("collateral_techniques", []):
                    techniques.setdefault(technique, {})
            connection.executemany("INSERT INTO techniques VALUES (?, ?, ?)",
                                   ((run_id, key, json.dumps(value, ensure_ascii=False))
                                    for key, value in sorted(techniques.items())))
            # La hoja Rulesets describe componentes de cada combinación histórica.
            # Conservamos todas sus filas y su motor; no las presentamos como versión actual.
            editorial_rules = {f"RS{i}": [] for i in range(1, 10)}
            for entry in editorial["rulesets"]:
                if not isinstance(entry, dict):
                    continue
                for code in entry.get("rs_membership_historical", []):
                    if code in editorial_rules:
                        editorial_rules[code].append(entry)
            connection.executemany("INSERT INTO rulesets VALUES (?, ?, ?, ?)",
                                   ((run_id, rs, json.dumps(rule_config[rs]),
                                     json.dumps(editorial_rules[rs], ensure_ascii=False))
                                    for rs in (f"RS{i}" for i in range(1, 10))))
            if data is not None:
                self._insert_results(connection, run_id, data, inventory, results_root)
            connection.commit()
        return run_id

    def _validate_report(self, data, inventory, mapping, denominator, rule_config):
        if not isinstance(data, dict) or not isinstance(data.get("motores"), dict):
            raise ValueError("Informe de métricas inválido")
        source = data["fuente"]
        if (source["inventario_sha256"] != sha256(self.paths["inventory"])
            or source["mapa_sha256"] != sha256(self.paths["map"])
            or int(source["flujos_benignos"]) != int(denominator["flujos_benignos"])):
            raise ValueError("Los hashes o el denominador del informe no coinciden")
        motors = data["motores"]
        if not motors or set(motors) - {"snort", "suricata"}:
            raise ValueError("Motores del informe no compatibles")
        names = {Path(row["ruta_relativa"]).stem for row in inventory if row["tipo"] == "ataque"}
        expected_rulesets = {key for key in rule_config if key.startswith("RS")}
        for motor, rulesets in motors.items():
            if set(rulesets) != expected_rulesets:
                raise ValueError(f"Rulesets incompletos para {motor}")
            for rs, measured in rulesets.items():
                if set(measured["ataques"]) != names:
                    raise ValueError(f"PCAP de ataque incompletos en {motor}/{rs}")
                for name, result in measured["ataques"].items():
                    validate_levels(result["exactos"], result["acumulados"], f"{motor}/{rs}/{name}")
                validate_levels(measured["benigno"], measured["benigno_acumulado"],
                                f"{motor}/{rs}/benigno")
                detected = sum(result["exactos"]["any"]["alertas"] > 0
                               for result in measured["ataques"].values())
                if detected != measured["capturas_ataque_con_alertas"]:
                    raise ValueError(f"Recuento de capturas con alertas incoherente: {motor}/{rs}")

    def _audit_original_files(self, results_root, motors):
        if not results_root.is_dir():
            raise FileNotFoundError(f"No se puede auditar la corrida: {results_root}")
        scripts = REPO_ROOT / "05-scripts/mobile"
        if str(scripts) not in sys.path:
            sys.path.insert(0, str(scripts))
        from auditar_corrida import auditar
        auditar(results_root, self.paths["inventory"], self.paths["map"], tuple(motors))

    def _insert_results(self, connection, run_id, data, inventory, results_root):
        by_name = {Path(row["ruta_relativa"]).stem: row for row in inventory
                   if row["tipo"] == "ataque"}
        for motor, rulesets in data["motores"].items():
            for rs, measured in rulesets.items():
                for row in inventory:
                    kind = "Ataques" if row["tipo"] == "ataque" else "Legitimo"
                    stem = Path(row["ruta_relativa"]).stem
                    log = results_root / motor / "logs" / rs / kind / f"{stem}.log"
                    if not log.is_file():
                        raise FileNotFoundError(f"Falta log del replay: {log}")
                    connection.execute("INSERT INTO replays VALUES (?, ?, ?, ?, ?, ?, ?)",
                                       (run_id, motor, rs, row["pcap_id"], "processed",
                                        str(log), sha256(log)))
                for stem, result in measured["ataques"].items():
                    pcap_id = by_name[stem]["pcap_id"]
                    for bucket, key in (("exact", "exactos"), ("cumulative", "acumulados")):
                        for level, metric in result[key].items():
                            connection.execute(
                                "INSERT INTO attack_results VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                                (run_id, motor, rs, pcap_id, bucket, level, metric["alertas"],
                                 metric["alertas_distintas_por_flujo"], metric["numero_sids"],
                                 metric["flujos_alertados"], json.dumps(metric["sids"])),
                            )
                for bucket, key in (("exact", "benigno"), ("cumulative", "benigno_acumulado")):
                    for level, metric in measured[key].items():
                        connection.execute(
                            "INSERT INTO benign_results VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                            (run_id, motor, rs, bucket, level, metric["alertas"],
                             metric["alertas_distintas_por_flujo"], metric["numero_sids"],
                             metric["flujos_alertados"], int(data["fuente"]["flujos_benignos"]),
                             json.dumps(metric["sids"])),
                        )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, default=DEFAULT_INVENTORY)
    parser.add_argument("--map", dest="mapping", type=Path, default=DEFAULT_MAP)
    parser.add_argument("--denominator", type=Path, default=DEFAULT_DENOMINATOR)
    parser.add_argument("--rulesets", type=Path, default=DEFAULT_RULESETS)
    parser.add_argument("--capture-hashes", type=Path, default=DEFAULT_CAPTURE_HASHES)
    parser.add_argument("--editorial", type=Path)
    parser.add_argument("--label", required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--catalog-only", action="store_true")
    mode.add_argument("--report", type=Path)
    args = parser.parse_args(argv)
    importer = RunImporter(args.database, args.inventory, args.mapping, args.denominator,
                           args.rulesets, args.capture_hashes, args.editorial)
    run_id = importer.import_run(args.label, report=args.report)
    print(json.dumps({"run_id": run_id, "mode": "catalog" if args.catalog_only else "results"}))


if __name__ == "__main__":
    main()
