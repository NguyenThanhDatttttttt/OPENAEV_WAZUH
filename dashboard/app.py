"""Read-only Flask dashboard for AI Security Agent JSON reports."""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path
from typing import Any

from flask import Flask, abort, jsonify, render_template, request

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from dashboard.agent_adapter import (
    AgentAdapter,
    DashboardServiceError,
    error_response,
    normalize_report,
)
from dashboard.dashboard_data import (
    build_metrics,
    detail_context,
    management_summary,
    risk_level as report_risk_level,
    risk_score as report_risk_score,
)


BASE_DIR = Path(__file__).resolve().parent
REPORTS_DIR = BASE_DIR.parent / "reports"
LOGGER = logging.getLogger(__name__)

app = Flask(__name__)
agent_adapter = AgentAdapter()


def _load_reports() -> list[dict[str, Any]]:
    """Load report files defensively so one malformed file does not break the UI."""
    reports: list[dict[str, Any]] = []
    if not REPORTS_DIR.is_dir():
        return reports

    for report_file in REPORTS_DIR.glob("*.json"):
        try:
            with report_file.open(encoding="utf-8") as file_handle:
                report = json.load(file_handle)
        except (OSError, json.JSONDecodeError):
            LOGGER.exception("Unable to load report file %s", report_file)
            continue

        if isinstance(report, dict):
            try:
                report = normalize_report(report)
            except DashboardServiceError:
                LOGGER.exception("Invalid report structure in %s", report_file)
                continue
            if report.get("incident_id"):
                report["_file_name"] = report_file.name
                reports.append(report)

    return sorted(reports, key=_generated_time, reverse=True)


def _generated_time(report: dict[str, Any]) -> str:
    metadata = report.get("analysis_metadata")
    return metadata.get("generated_at", "") if isinstance(metadata, dict) else ""


def _risk_level(report: dict[str, Any]) -> str:
    return report_risk_level(report)


def _risk_score(report: dict[str, Any]) -> Any:
    return report_risk_score(report)


@app.template_filter("risk_level")
def risk_level_filter(report: dict[str, Any]) -> str:
    return _risk_level(report)


@app.template_filter("risk_score")
def risk_score_filter(report: dict[str, Any]) -> Any:
    return _risk_score(report)


@app.template_filter("generated_time")
def generated_time(report: dict[str, Any]) -> str:
    return _generated_time(report).replace("T", " ").replace("+00:00", " UTC") or "—"


@app.route("/")
def dashboard() -> str:
    reports = _load_reports()
    return render_template("dashboard.html", reports=reports, metrics=build_metrics(reports))


@app.route("/incidents")
def incidents() -> str:
    return render_template("incidents.html", reports=_load_reports())


@app.route("/executive-summary")
def executive_summary() -> str:
    """Show a deterministic management overview from generated report JSON."""
    metrics = build_metrics(_load_reports())
    return render_template(
        "executive_summary.html",
        metrics=metrics,
        summary=management_summary(metrics),
    )


@app.route("/incidents/<incident_id>")
def incident_detail(incident_id: str) -> str:
    report = next(
        (item for item in _load_reports() if item.get("incident_id") == incident_id), None
    )
    if report is None:
        abort(404)
    return render_template("incident_detail.html", report=report, detail=detail_context(report))


@app.post("/api/incidents/<incident_id>/chat")
def incident_chat(incident_id: str) -> tuple[Any, int] | Any:
    """Answer one temporary dashboard question for the selected report."""
    report = next(
        (item for item in _load_reports() if item.get("incident_id") == incident_id), None
    )
    if report is None:
        abort(404)

    payload = request.get_json(silent=True)
    question = payload.get("question") if isinstance(payload, dict) else None
    history = payload.get("history", []) if isinstance(payload, dict) else []
    if history is not None and not isinstance(history, list):
        error = DashboardServiceError("invalid_input", "Lịch sử chat có định dạng không hợp lệ.", 400)
        return jsonify(error_response(error)), error.status_code

    try:
        result = agent_adapter.answer_question(report, question)
    except DashboardServiceError as error:
        return jsonify(error_response(error)), error.status_code
    return jsonify(result)


@app.post("/api/incidents/<incident_id>/explanations/<topic>")
def incident_explanation(incident_id: str, topic: str) -> tuple[Any, int] | Any:
    """Generate a temporary, report-grounded explanation for a detail-page topic."""
    if topic not in {"risk_score", "rule_level", "mitre", "ioc"}:
        abort(404)

    report = next(
        (item for item in _load_reports() if item.get("incident_id") == incident_id), None
    )
    if report is None:
        abort(404)

    detail = detail_context(report)
    breakdown = detail["breakdown"]
    if topic == "risk_score":
        text = f"Risk Score là {detail['risk_score']}/100. Đóng góp hiện có: " + ", ".join(f"{key.replace('_', ' ').title()}: +{value}" for key, value in breakdown.items()) + "."
    elif topic == "rule_level":
        levels = sorted({str(event.get("rule_level")) for event in detail["timeline"] if event.get("rule_level") is not None})
        text = f"Báo cáo có Rule Level: {', '.join(levels) if levels else 'không có dữ liệu'}. Giá trị này được dùng trong phần Rule Level của score breakdown khi có mặt."
    elif topic == "mitre":
        text = "MITRE mô tả các kỹ thuật ATT&CK được báo cáo." if report.get("mitre") else "Không có kỹ thuật MITRE ATT&CK nào trong báo cáo này."
    else:
        count = sum(len(values) for values in detail["ioc"].values() if isinstance(values, list))
        text = f"Báo cáo có {count} IOC được liệt kê." if count else "Không có IOC nào được liệt kê trong báo cáo này."
    return jsonify({"title": topic.replace("_", " ").title(), "explanation": text})


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    app.run(debug=False)
