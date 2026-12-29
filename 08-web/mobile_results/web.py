"""Servidor local de consulta para el estudio Mobile.

La web solo lee SQLite. Las importaciones y correcciones se realizan con los
comandos versionados, de modo que mirar un resultado no modifica la evidencia.
"""

from __future__ import annotations

import os
from pathlib import Path
from flask import Flask, abort, render_template, request, url_for

from .metrics import METRIC_DEFINITIONS
from .service import StudyService
from .storage import Database


DEFAULT_DATABASE = Path(__file__).resolve().parents[1] / "data/results.sqlite"


def create_app(database_path: str | Path | None = None) -> Flask:
    """Construye una instancia de Flask para WSL o para pruebas aisladas."""
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config["DATABASE_PATH"] = str(database_path or os.environ.get(
        "MOBILE_RESULTS_DB", DEFAULT_DATABASE))
    app.config["SECRET_KEY"] = None  # No hay sesiones ni acciones de escritura.
    service = StudyService(Database(app.config["DATABASE_PATH"]))

    def selection_context() -> dict:
        try:
            run, selection = service.selections(
                request.args.get("run"), request.args.get("motor"),
                request.args.get("rs"), request.args.get("priority", "4"))
        except ValueError as exc:
            abort(400, description=str(exc))
        return {
            "run": run,
            "selection": selection,
            "runs": service.database.runs(),
            "motors": service.database.motors(run["id"]) if run else [],
            "rulesets": service.database.rulesets(run["id"]) if run else [],
            "definitions": METRIC_DEFINITIONS,
        }

    def page_url(endpoint: str, **extra) -> str:
        """Conserva la selección entre vistas sin almacenar estado en sesión."""
        selected = {key: request.args[key] for key in ("run", "motor", "rs", "priority")
                    if key in request.args}
        selected.update({key: value for key, value in extra.items() if value is not None})
        return url_for(endpoint, **selected)

    @app.context_processor
    def helpers():
        return {"page_url": page_url}

    @app.template_filter("percent")
    def percent(value):
        return "Pendiente" if value is None else f"{value * 100:.2f} %".replace(".", ",")

    @app.template_filter("count")
    def count(value):
        return "Pendiente" if value is None else f"{value:,}".replace(",", ".")

    @app.template_filter("ratio")
    def ratio(value):
        return "Pendiente" if value is None else f"{value:.3f}".replace(".", ",")

    @app.get("/")
    def overview():
        context = selection_context()
        if context["selection"]:
            context["snapshot"] = service.snapshot(context["selection"])
            context["matrix"] = service.ruleset_matrix(context["selection"])
            context["max_fpr"] = max((row["fpr"] for row in context["matrix"]
                                      if row["fpr"] is not None), default=0)
            context["techniques"] = service.technique_coverage(context["selection"])
        return render_template("overview.html", **context)

    @app.get("/ataques")
    def attacks():
        context = selection_context()
        if context["selection"]:
            selected = context["selection"]
            captures = service.database.captures(selected.run_id, "ataque")
            results = {row["pcap_id"]: row for row in
                       service.database.attack_results(selected.run_id, selected.motor,
                                                       selected.rs, selected.priority)}
            term = request.args.get("q", "").strip().casefold()
            technique = request.args.get("technique", "").strip()
            context.update({
                "captures": [row for row in captures if
                             (not term or term in row["pcap_name"].casefold()
                              or term in (row["editorial"].get("attack_name") or "").casefold())
                             and (not technique or any(item["technique_id"] == technique
                                                       for item in row["techniques"]))],
                "results": results,
                "term": request.args.get("q", ""),
                "technique": technique,
                "techniques": service.database.techniques(selected.run_id),
            })
        return render_template("attacks.html", **context)

    @app.get("/ataques/<path:pcap_id>")
    def capture_detail(pcap_id):
        context = selection_context()
        if not context["selection"]:
            abort(404)
        detail = service.capture_detail(context["selection"], pcap_id)
        if detail is None:
            abort(404)
        context["detail"] = detail
        return render_template("capture.html", **context)

    @app.get("/legitimo")
    def legitimate():
        context = selection_context()
        if context["selection"]:
            context["snapshot"] = service.snapshot(context["selection"])
            context["captures"] = service.database.captures(
                context["selection"].run_id, "benigno")
        return render_template("legitimate.html", **context)

    @app.get("/rulesets")
    def rulesets():
        return render_template("rulesets.html", **selection_context())

    @app.get("/rendimiento")
    def performance():
        context = selection_context()
        if context["selection"]:
            context["matrix"] = service.ruleset_matrix(context["selection"])
            context["snapshot"] = service.snapshot(context["selection"])
        return render_template("performance.html", **context)

    @app.get("/poda")
    def pruning():
        return render_template("pruning.html", **selection_context())

    @app.get("/evidencia")
    def evidence():
        context = selection_context()
        if context["selection"]:
            context["sources"] = service.database.sources(context["selection"].run_id)
            context["replays"] = service.database.replays(
                context["selection"].run_id, context["selection"].motor,
                context["selection"].rs)
        return render_template("evidence.html", **context)

    @app.get("/metricas")
    def metric_dictionary():
        return render_template("metrics.html", **selection_context())

    @app.errorhandler(400)
    @app.errorhandler(404)
    def request_error(error):
        return render_template("error.html", message=error.description,
                               status=error.code), error.code

    return app


def main() -> None:
    app = create_app()
    # Solo la máquina local puede consultar el estudio.
    app.run(host="127.0.0.1", port=int(os.environ.get("MOBILE_RESULTS_PORT", "8765")),
            debug=False)


if __name__ == "__main__":
    main()
