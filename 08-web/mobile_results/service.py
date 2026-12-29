"""Consultas del estudio y cálculos listos para mostrar en la web.

La capa de vistas no suma subtotales de PCAP benignos ni interpreta una alerta
bruta como prueba de que una firma detectó la técnica del ataque.
"""

from __future__ import annotations

from dataclasses import dataclass

from .metrics import MetricCalculator
from .storage import Database


@dataclass(frozen=True)
class Selection:
    """Una sola combinación reproducible dentro de una corrida."""

    run_id: str
    motor: str
    rs: str
    priority: int = 4


class StudyService:
    """Une catálogo, resultados y definiciones sin depender del Excel."""

    def __init__(self, database: Database):
        self.database = database

    def selections(self, run_id: str | None, motor: str | None, rs: str | None,
                   priority: int | str = 4) -> tuple[dict | None, Selection | None]:
        runs = self.database.runs()
        if not runs:
            return None, None
        run = self.database.run(run_id) if run_id else runs[0]
        if run is None:
            raise ValueError("La ejecución solicitada no existe")
        motors = run["motors"]
        rulesets = [row["code"] for row in self.database.rulesets(run["id"])]
        if motor and motor not in motors:
            raise ValueError("El motor no pertenece a esta ejecución")
        if rs and rs not in rulesets:
            raise ValueError("El ruleset no pertenece a esta ejecución")
        if str(priority) not in {"1", "2", "3", "4"}:
            raise ValueError("La prioridad debe estar entre 1 y 4")
        selected = Selection(run["id"], motor or (motors[0] if motors else ""),
                             rs or (rulesets[0] if rulesets else ""), int(priority))
        return run, selected

    def snapshot(self, selection: Selection) -> dict:
        """Calcula tasas solo si la combinación tiene datos completos.

        La detección aquí es *por alertas brutas en un PCAP*, y se etiqueta así
        para evitar atribuir el tráfico de fondo a la técnica. Las tasas de
        benigno se calculan sobre el agregado de toda la corrida.
        """
        captures = self.database.captures(selection.run_id, "ataque")
        attack_rows = self.database.attack_results(
            selection.run_id, selection.motor, selection.rs, selection.priority)
        benign = self.database.benign_results(
            selection.run_id, selection.motor, selection.rs, selection.priority)
        run = self.database.run(selection.run_id)
        replays = self.database.replays(selection.run_id, selection.motor, selection.rs)
        attack_replays = {row["pcap_id"] for row in replays if row["pcap_id"] in {
            capture["pcap_id"] for capture in captures} and row["status"] == "processed"}
        complete = (run is not None and run["status"] == "report_validated"
                    and bool(captures) and len(attack_replays) == len(captures)
                    and len(attack_rows) == len(captures)
                    and len({row["pcap_id"] for row in attack_rows}) == len(captures))
        detected = sum(row["alerts"] > 0 for row in attack_rows) if complete else None
        evaluated = len(captures) if complete else None
        fp_flows = benign["alerted_flows"] if benign else None
        benign_flows = benign["total_flows"] if benign else None
        detection = MetricCalculator.detection_by_pcap(detected, evaluated)
        fpr = MetricCalculator.false_positive_rate(fp_flows, benign_flows)
        tnr = MetricCalculator.true_negative_rate(fp_flows, benign_flows)
        gm = MetricCalculator.geometric_mean(detection, tnr)
        attack_correlated = (
            sum(row["distinct_alerts_per_flow"] for row in attack_rows) if complete else None)
        benign_correlated = benign["distinct_alerts_per_flow"] if benign else None
        attack_signatures = (
            MetricCalculator.unique_gid_sid(
                sid for row in attack_rows for sid, _ in row["sid_counts"])
            if complete else None)
        return {
            "captures": captures,
            "attack_rows": attack_rows,
            "benign": benign,
            "attack_complete": complete,
            "detected_pcaps": detected,
            "evaluated_pcaps": evaluated,
            "pcap_detection": detection,
            "fpr": fpr,
            "tnr": tnr,
            "gm": gm,
            "fttar": MetricCalculator.correlated_false_to_true_alerts(
                benign_correlated, attack_correlated),
            "attack_signatures": attack_signatures,
            "benign_signatures": benign["unique_signatures"] if benign else None,
            "attack_alerts": sum(row["alerts"] for row in attack_rows) if complete else None,
            "benign_alerts": benign["alerts"] if benign else None,
            "scope": "alertas brutas; atribución a técnica pendiente",
        }

    def technique_coverage(self, selection: Selection) -> list[dict]:
        """Relaciona técnicas y capturas; no atribuye alertas a una técnica."""
        grouped: dict[str, dict] = {}
        for capture in self.database.captures(selection.run_id, "ataque"):
            for item in capture["techniques"]:
                entry = grouped.setdefault(item["technique_id"], {
                    "technique_id": item["technique_id"], "captures": 0,
                    "principal": 0, "collateral": 0,
                })
                entry["captures"] += 1
                entry["principal" if item["role"] == "principal" else "collateral"] += 1
        return sorted(grouped.values(), key=lambda row: row["technique_id"])

    def ruleset_matrix(self, selection: Selection) -> list[dict]:
        """Una fila por combinación RS; nunca combina motores o ejecuciones."""
        rows = []
        for ruleset in self.database.rulesets(selection.run_id):
            subset = Selection(selection.run_id, selection.motor, ruleset["code"],
                               selection.priority)
            snapshot = self.snapshot(subset)
            rows.append({
                "code": ruleset["code"],
                "members": ruleset["members"],
                "detected_pcaps": snapshot["detected_pcaps"],
                "evaluated_pcaps": snapshot["evaluated_pcaps"],
                "pcap_detection": snapshot["pcap_detection"],
                "benign_alerted_flows": (
                    snapshot["benign"]["alerted_flows"] if snapshot["benign"] else None),
                "benign_total_flows": (
                    snapshot["benign"]["total_flows"] if snapshot["benign"] else None),
                "fpr": snapshot["fpr"],
                "gm": snapshot["gm"],
            })
        return rows

    def capture_detail(self, selection: Selection, pcap_id: str) -> dict | None:
        """Devuelve evidencia de una captura sin abrir el archivo de red."""
        captures = self.database.captures(selection.run_id, "ataque")
        capture = next((row for row in captures if row["pcap_id"] == pcap_id), None)
        if capture is None:
            return None
        results = self.database.attack_results(
            selection.run_id, selection.motor, selection.rs, selection.priority)
        result = next((row for row in results if row["pcap_id"] == pcap_id), None)
        replays = self.database.replays(selection.run_id, selection.motor, selection.rs)
        replay = next((row for row in replays if row["pcap_id"] == pcap_id), None)
        return {"capture": capture, "result": result, "replay": replay}
