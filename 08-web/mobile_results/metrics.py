"""Métricas vigentes del estudio Mobile, independientes del Excel y de la BD.

Las tasas se guardan como fracciones (0..1). Solo la capa de presentación las
convierte a porcentajes. ``None`` significa dato ausente o cociente indefinido;
un cero numérico significa que hubo una observación válida de valor cero.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Iterable, Mapping


GID_SID = re.compile(r"^[0-9]+:[0-9]+$")
PRIORITIES = (1, 2, 3, 4)


@dataclass(frozen=True)
class MetricDefinition:
    """Contrato visible al pulsar «¿Qué mide?» en la interfaz."""

    key: str
    name: str
    acronym: str
    description: str
    numerator: str
    denominator: str
    unit: str
    caveat: str = ""


METRIC_DEFINITIONS: dict[str, MetricDefinition] = {
    "benign_pcaps": MetricDefinition(
        "benign_pcaps", "Capturas legítimas", "#PCAP benignos",
        "Número de archivos PCAP que componen la población legítima de la ejecución.",
        "PCAP benignos del inventario", "No aplica", "capturas",
        "Las capturas no se tratan como estudios separados al calcular el FPR.",
    ),
    "detected_pcaps": MetricDefinition(
        "detected_pcaps", "PCAP de ataque con alerta", "#PCAP detectados",
        "Número de capturas de ataque que contienen al menos una alerta para el motor, ruleset y prioridad elegidos.",
        "PCAP con alerta", "No aplica", "capturas",
        "Es un recuento de alertas brutas, no una atribución automática de la técnica.",
    ),
    "benign_flows": MetricDefinition(
        "benign_flows", "Flujos legítimos evaluados", "#Flujos benignos",
        "Población total de flujos del conjunto legítimo de la ejecución.",
        "Flujos de todos los PCAP benignos", "No aplica", "flujos",
        "El conjunto completo se agrega una sola vez.",
    ),
    "benign_alerted_flows": MetricDefinition(
        "benign_alerted_flows", "Flujos legítimos alertados", "#Flujos FP",
        "Número de flujos benignos distintos con al menos una alerta.",
        "Flujos con alerta en todo el conjunto benigno", "No aplica", "flujos",
    ),
    "pcap_detection": MetricDefinition(
        "pcap_detection", "Detección por PCAP", "D-PCAP",
        "Fracción de capturas de ataque con al menos una alerta atribuida según el criterio indicado.",
        "PCAP de ataque detectados", "PCAP de ataque evaluados", "fracción",
        "Indicar siempre si las alertas son brutas o están cruzadas con flujos marcados.",
    ),
    "fpr": MetricDefinition(
        "fpr", "Tasa de falsos positivos por flujo", "FPR",
        "Parte de todos los flujos benignos que produjo una o más alertas.",
        "Flujos benignos alertados distintos", "Todos los flujos benignos", "fracción",
        "Los PCAP benignos se agregan en una única población; la clave incluye el PCAP.",
    ),
    "tnr": MetricDefinition(
        "tnr", "Especificidad", "TNR",
        "Parte de los flujos benignos que no produjo alertas.",
        "Flujos benignos sin alerta", "Todos los flujos benignos", "fracción",
    ),
    "gm": MetricDefinition(
        "gm", "Media geométrica", "GM",
        "Raíz del producto de la detección por PCAP y la especificidad por flujo benigno.",
        "Detección por PCAP × especificidad", "No tiene denominador propio", "fracción",
        "Combina dos unidades de observación distintas, como en la Tabla 4 vigente.",
    ),
    "fttar": MetricDefinition(
        "fttar", "Relación de alertas correladas falsas/verdaderas", "FTTAR",
        "Cociente de alertas benignas y de ataque distintas por firma y flujo.",
        "Alertas benignas distintas por firma y flujo",
        "Alertas de ataque distintas por firma y flujo", "cociente",
        "Queda indefinida si no hay alertas correladas en las capturas de ataque.",
    ),
    "unique_signatures": MetricDefinition(
        "unique_signatures", "Firmas distintas", "#GID:SID",
        "Número de parejas GID:SID diferentes en el conjunto seleccionado.",
        "Parejas GID:SID únicas", "No aplica", "firmas",
        "Una misma firma en varios PCAP se cuenta una sola vez.",
    ),
    "attack_alerts": MetricDefinition(
        "attack_alerts", "Alertas en capturas de ataque", "#Alertas ataque",
        "Número de eventos de alerta observados en capturas de ataque.",
        "Eventos de alerta", "No aplica", "alertas",
        "Las alertas brutas pueden incluir tráfico de fondo; no equivalen por sí solas a detección atribuible.",
    ),
    "benign_alerts": MetricDefinition(
        "benign_alerts", "Alertas en tráfico legítimo", "#Alertas FP",
        "Número de eventos de alerta en toda la población benigna.",
        "Eventos de alerta benignos", "No aplica", "alertas",
    ),
}


def _count(value: int | None, label: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{label} debe ser un entero no negativo")
    return value


def _rate(part: int | None, total: int | None, label: str) -> float | None:
    part = _count(part, label)
    total = _count(total, "total")
    if part is None or total is None:
        return None
    if part > total:
        raise ValueError(f"{label} supera el total")
    if total == 0:
        return None
    return part / total


class MetricCalculator:
    """Opera sobre recuentos con significado; nunca sobre posiciones de celdas."""

    @staticmethod
    def detection_by_pcap(detected: int | None, evaluated: int | None) -> float | None:
        """La Tabla 4 divide PCAP detectados entre todos los PCAP de ataque."""
        return _rate(detected, evaluated, "PCAP detectados")

    @staticmethod
    def false_positive_rate(fp_flows: int | None, benign_flows: int | None) -> float | None:
        """FPR: un flujo benigno cuenta una vez aunque dispare varias firmas."""
        return _rate(fp_flows, benign_flows, "flujos benignos alertados")

    @staticmethod
    def true_negative_flows(fp_flows: int | None, benign_flows: int | None) -> int | None:
        """TN = población benigna - flujos benignos alertados."""
        fp_flows = _count(fp_flows, "flujos benignos alertados")
        benign_flows = _count(benign_flows, "flujos benignos")
        if fp_flows is None or benign_flows is None:
            return None
        if fp_flows > benign_flows:
            raise ValueError("Flujos benignos alertados superan la población")
        return benign_flows - fp_flows

    @classmethod
    def true_negative_rate(cls, fp_flows: int | None, benign_flows: int | None) -> float | None:
        """TNR = TN / todos los flujos benignos."""
        return _rate(cls.true_negative_flows(fp_flows, benign_flows), benign_flows, "flujos TN")

    @staticmethod
    def geometric_mean(detection: float | None, specificity: float | None) -> float | None:
        """GM = sqrt(detección por PCAP × TNR), fórmula vigente de Tabla 4."""
        if detection is None or specificity is None:
            return None
        for label, value in (("detección", detection), ("especificidad", specificity)):
            if not isinstance(value, (int, float)) or not math.isfinite(value) or not 0 <= value <= 1:
                raise ValueError(f"{label} debe estar entre 0 y 1")
        return math.sqrt(detection * specificity)

    @staticmethod
    def correlated_false_to_true_alerts(
        benign_alerts: int | None, attack_alerts: int | None,
    ) -> float | None:
        """FTTAR comparte la definición de `metricas_poda.usabilidad_correlada`."""
        benign_alerts = _count(benign_alerts, "alertas benignas correladas")
        attack_alerts = _count(attack_alerts, "alertas de ataque correladas")
        if benign_alerts is None or attack_alerts is None or attack_alerts == 0:
            return None
        return benign_alerts / attack_alerts

    @staticmethod
    def unique_gid_sid(signatures: Iterable[str] | None) -> int | None:
        """Une GID:SID entre PCAP; no suma los totales individuales de firmas."""
        if signatures is None:
            return None
        seen: set[str] = set()
        for signature in signatures:
            if not GID_SID.fullmatch(signature):
                raise ValueError(f"Identificador de firma inválido: {signature!r}")
            seen.add(signature)
        return len(seen)

    @staticmethod
    def alerted_benign_flows(keys: Iterable[tuple[str, str]] | None) -> int | None:
        """Une flujos por (PCAP, flujo), no por un flow ID aislado."""
        if keys is None:
            return None
        seen: set[tuple[str, str]] = set()
        for pcap, flow in keys:
            if not pcap or not flow:
                raise ValueError("Un flujo benigno necesita PCAP e identificador")
            seen.add((pcap, flow))
        return len(seen)

    @staticmethod
    def cumulative_alerts_by_priority(priorities: Iterable[int] | None) -> dict[int, int] | None:
        """Snort ≤1 es el nivel más estricto; ≤4 contiene todas las prioridades."""
        if priorities is None:
            return None
        exact = {priority: 0 for priority in PRIORITIES}
        for priority in priorities:
            if isinstance(priority, bool) or priority not in PRIORITIES:
                raise ValueError(f"Prioridad fuera de 1–4: {priority!r}")
            exact[priority] += 1
        return {limit: sum(exact[p] for p in PRIORITIES if p <= limit) for limit in PRIORITIES}

    @staticmethod
    def detected_pcaps(pcap_alerts: Mapping[str, int | None] | None) -> int | None:
        """Cuenta PCAP con alerta; un log ausente invalida el recuento."""
        if pcap_alerts is None:
            return None
        counts = [_count(value, f"alertas de {pcap}") for pcap, value in pcap_alerts.items()]
        if any(value is None for value in counts):
            return None
        return sum(value > 0 for value in counts)

    @classmethod
    def pruning_snapshot(
        cls, detected_pcaps: int | None, evaluated_pcaps: int | None,
        fp_flows: int | None, benign_flows: int | None,
        benign_correlated_alerts: int | None, attack_correlated_alerts: int | None,
    ) -> dict[str, float | None]:
        """La misma definición inicial y posterior a la poda; sin cifras inventadas."""
        detection = cls.detection_by_pcap(detected_pcaps, evaluated_pcaps)
        fpr = cls.false_positive_rate(fp_flows, benign_flows)
        tnr = cls.true_negative_rate(fp_flows, benign_flows)
        return {
            "pcap_detection": detection,
            "fpr": fpr,
            "tnr": tnr,
            "gm": cls.geometric_mean(detection, tnr),
            "fttar": cls.correlated_false_to_true_alerts(
                benign_correlated_alerts, attack_correlated_alerts,
            ),
        }
