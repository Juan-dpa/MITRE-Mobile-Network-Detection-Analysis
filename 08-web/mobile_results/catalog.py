"""Exporta una vez el catálogo editorial del Excel Mobile.

La aplicación lee el JSON resultante; no abre XLSX durante la consulta.
Los nombres de columna siguientes pertenecen únicamente al adaptador de migración.
"""

import argparse
import csv
import hashlib
import json
import re
import sys
import zipfile
from datetime import datetime, timedelta
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_WORKBOOK = ROOT / "Tablas 2, 3, 4, 5 MOBILE (con FG-PA).xlsx"
DEFAULT_MAP = ROOT / "02-analysis/metadata/inventario/mapa_ataques_tecnicas.csv"
DEFAULT_OUTPUT = ROOT / "08-web/data/catalogo_mobile.json"
TECHNIQUE_ID = re.compile(r"T\d{4}(?:\.\d{3})?")
MOJIBAKE_PAIR = re.compile(r"Ã[\u0080-\u00bf]")


def repair_encoding(value):
    """Corrige únicamente pares UTF-8 que llegaron al Excel como Latin-1.

    Algunas notas heredadas mezclan texto correcto y secuencias como «Ã©».
    Reparar solo esos pares conserva el resto del contenido y la procedencia.
    """
    if isinstance(value, str):
        return MOJIBAKE_PAIR.sub(
            lambda match: match.group().encode("latin-1").decode("utf-8"), value)
    if isinstance(value, list):
        return [repair_encoding(item) for item in value]
    if isinstance(value, dict):
        return {key: repair_encoding(item) for key, item in value.items()}
    return value


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def integer(value: str | None) -> int | None:
    if value is None or value.strip() in ("", "—", "-"):
        return None
    if not re.fullmatch(r"\d+", value.strip()):
        raise ValueError(f"Se esperaba un entero y aparece {value!r}")
    return int(value)


def excel_date(value: str | None) -> str | None:
    if not value:
        return None
    if re.fullmatch(r"\d+", value):
        return (datetime(1899, 12, 30) + timedelta(days=int(value))).date().isoformat()
    return value


def load_catalog(path: Path) -> dict:
    """Carga el catálogo exportado sin ninguna dependencia del libro Excel."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema_version") != 1:
        raise ValueError("Versión de catálogo no admitida")
    captures = data.get("captures")
    if not isinstance(captures, list) or len({c["pcap_name"] for c in captures}) != len(captures):
        raise ValueError("Capturas duplicadas o mal formadas en el catálogo")
    return data


def export_catalog(workbook: Path = DEFAULT_WORKBOOK,
                   mapping: Path = DEFAULT_MAP) -> dict:
    """Traslada las fichas editoriales a claves estables y conserva la procedencia."""
    # El adaptador de XLSX comparte con el pipeline el lector ZIP/XML ya probado.
    sys.path.insert(0, str(ROOT / "05-scripts/mobile"))
    from actualizar_excel_mobile import hoja, rutas_hojas  # noqa: PLC0415
    from volcar_resultados_excel_integrado import cadenas_compartidas, texto_celda  # noqa: PLC0415

    with mapping.open(encoding="utf-8-sig", newline="") as handle:
        map_rows = list(csv.DictReader(handle))
    map_names = {row["pcap"] for row in map_rows}
    if len(map_rows) != 33 or len(map_names) != 33:
        raise ValueError("El mapa de técnicas no contiene 33 PCAP únicos")

    with zipfile.ZipFile(workbook) as archive:
        if archive.testzip() is not None:
            raise ValueError("El libro Excel está dañado")
        paths = rutas_hojas(archive)
        shared = cadenas_compartidas(archive)
        required = {"(A) Ataques", "Rulesets", "Techniques"}
        if not required <= paths.keys():
            raise ValueError(f"Faltan hojas: {required - paths.keys()}")

        def sheet(name: str):
            return hoja(archive, paths[name])

        def value(root, cell: str) -> str | None:
            return texto_celda(root, cell, shared)

        attacks = sheet("(A) Ataques")
        captures = []
        for row in range(3, 36):
            name = value(attacks, f"M{row}")
            if not name or not name.endswith((".pcap", ".pcapng")):
                raise ValueError(f"PCAP final ausente en la fila {row}")
            subtechnique = value(attacks, f"H{row}")
            main_id = subtechnique if subtechnique and TECHNIQUE_ID.fullmatch(subtechnique) else value(attacks, f"F{row}")
            if not main_id or not TECHNIQUE_ID.fullmatch(main_id):
                raise ValueError(f"Técnica principal no válida en {name}")
            level = value(attacks, f"V{row}")
            if level not in ("LV1", "LV2"):
                raise ValueError(f"Nivel de ataque no válido en {name}: {level!r}")
            collateral_text = value(attacks, f"AJ{row}") or ""
            # La descripción también puede repetir la técnica principal.
            collateral_ids = [identifier for identifier in dict.fromkeys(TECHNIQUE_ID.findall(collateral_text))
                              if identifier != main_id]
            captures.append({
                "pcap_name": name,
                "main_technique": main_id,
                "collateral_techniques": collateral_ids,
                "collateral_description": collateral_text or None,
                "attack_level": level,
                "attack_level_justification": value(attacks, f"W{row}"),
                "pcap_validation": value(attacks, f"Y{row}"),
                "ids_suitable": value(attacks, f"AK{row}"),
                "firewall_suitable": value(attacks, f"AP{row}"),
                "network_detectability": value(attacks, f"Q{row}"),
                "detection_mechanism": value(attacks, f"R{row}"),
                "flow_or_dpi": value(attacks, f"S{row}"),
                "flow_or_dpi_reason": value(attacks, f"T{row}"),
                "attack_name": value(attacks, f"I{row}"),
                "tool": value(attacks, f"K{row}"),
                "protocol": value(attacks, f"J{row}"),
                "attack_flow_count": integer(value(attacks, f"AU{row}")),
                "attack_message_count": integer(value(attacks, f"AW{row}")),
                "principal_instance_count": integer(value(attacks, f"AX{row}")),
                "collateral_instance_count": integer(value(attacks, f"AY{row}")),
                "total_instance_count": integer(value(attacks, f"AZ{row}")),
                "notes": {
                    "generation": value(attacks, f"X{row}"),
                    "attack_implementation": value(attacks, f"U{row}"),
                    "collateral_explanation": value(attacks, f"AV{row}"),
                    "ids_results_historical": value(attacks, f"Z{row}"),
                    "snort_comments": value(attacks, f"BA{row}"),
                    "firewall_replay": value(attacks, f"AL{row}"),
                    "tcp_syn": value(attacks, f"AM{row}"),
                    "mtu": value(attacks, f"AN{row}"),
                },
            })

        capture_names = {capture["pcap_name"] for capture in captures}
        if len(captures) != 33 or capture_names != map_names:
            raise ValueError("Las 33 capturas del Excel no coinciden con el mapa vigente")

        source_techniques = sheet("Techniques")
        techniques = []
        for row in range(3, 15):
            identifier = value(source_techniques, f"B{row}")
            if identifier and TECHNIQUE_ID.fullmatch(identifier):
                techniques.append({
                    "id": identifier,
                    "name": value(source_techniques, f"C{row}"),
                    "tactic_ids": value(source_techniques, f"D{row}"),
                    "tactic_names": value(source_techniques, f"E{row}"),
                    "subtechnique_count": integer(value(source_techniques, f"F{row}")),
                    "network_detection": value(source_techniques, f"G{row}"),
                    "only_network_detection": value(source_techniques, f"H{row}"),
                })

        source_rules = sheet("Rulesets")
        rulesets = []
        for engine, rows in (("snort", range(6, 11)), ("suricata", range(36, 41))):
            for row in rows:
                rulesets.append({
                    "engine": engine,
                    "name": " ".join((value(source_rules, f"A{row}") or "").split()),
                    "description": value(source_rules, f"B{row}"),
                    "file": value(source_rules, f"C{row}"),
                    "rule_count_historical": integer(value(source_rules, f"D{row}")),
                    "version_historical": value(source_rules, f"E{row}"),
                    "date_historical": excel_date(value(source_rules, f"F{row}")),
                    "rs_membership_historical": [f"RS{n}" for n, col in enumerate("GHIJKLMNO", 1)
                                                 if value(source_rules, f"{col}{row}") == "✔"],
                })

        risk_levels = []
        for row in range(26, 31):
            risk_levels.append({
                "level": integer(value(source_rules, f"A{row}")),
                "snort_priority_label": value(source_rules, f"B{row}"),
                "fortigate_ips_severity": value(source_rules, f"C{row}"),
                "fortigate_app_risk": value(source_rules, f"D{row}"),
                "palo_alto_ips_severity": value(source_rules, f"E{row}"),
                "palo_alto_app_risk": integer(value(source_rules, f"F{row}")),
            })

    return repair_encoding({
        "schema_version": 1,
        "source": {
            "workbook_name": workbook.name,
            "workbook_sha256": sha256(workbook),
            "attack_map_name": mapping.name,
            "attack_map_sha256": sha256(mapping),
            "scope": "campos editoriales vigentes; métricas de corrida no incluidas",
            "text_normalization": "pares UTF-8 mal decodificados como Latin-1",
        },
        "captures": captures,
        "techniques": techniques,
        "rulesets": rulesets,
        "risk_levels": risk_levels,
    })


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workbook", type=Path, default=DEFAULT_WORKBOOK)
    parser.add_argument("--map", type=Path, default=DEFAULT_MAP)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(f"El catálogo ya existe: {args.output}")
    data = export_catalog(args.workbook, args.map)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Catálogo exportado: {len(data['captures'])} PCAP, "
          f"{len(data['techniques'])} técnicas, {len(data['rulesets'])} paquetes")


if __name__ == "__main__":
    main()
