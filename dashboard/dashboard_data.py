"""Deterministic presentation data derived from generated incident reports."""

from __future__ import annotations

from collections import Counter
from typing import Any


def risk_level(report: dict[str, Any]) -> str:
    risk = report.get("risk")
    value = risk.get("level", risk.get("risk_level")) if isinstance(risk, dict) else None
    return str(value or report.get("severity") or "Unknown")


def risk_score(report: dict[str, Any]) -> int:
    risk = report.get("risk")
    value = risk.get("score", risk.get("risk_score", 0)) if isinstance(risk, dict) else 0
    return value if isinstance(value, int | float) else 0


def classification(report: dict[str, Any]) -> str:
    """Classify from the Gemini-produced report summary, without adding evidence."""
    value = report.get("classification")
    if isinstance(value, str) and value.strip():
        return value.strip()
    summary = report.get("summary")
    text = " ".join(str(value) for value in summary.values()) if isinstance(summary, dict) else ""
    text = text.lower()
    if any(term in text for term in ("malicious", "malware", "credential dumping", "reverse shell")):
        return "Malicious Activity"
    if any(term in text for term in ("suspicious", "persistence", "failed login", "encoded powershell")):
        return "Suspicious Activity"
    if any(term in text for term in ("administrative", "administrator", "installation", "windows update")):
        return "Administrative Activity"
    return "Normal Activity"


def detail_context(report: dict[str, Any]) -> dict[str, Any]:
    """Provide display-ready, evidence-based detail page values."""
    risk = report.get("risk") if isinstance(report.get("risk"), dict) else {}
    breakdown = risk.get("score_breakdown") if isinstance(risk.get("score_breakdown"), dict) else {}
    timeline = [item for item in report.get("timeline", []) or [] if isinstance(item, dict)]
    ioc = report.get("ioc") if isinstance(report.get("ioc"), dict) else {}
    evidence: list[str] = []
    if not any(ioc.get(key) for key in ("processes", "files", "registry", "ips", "domains", "users")):
        evidence.append("No IOC detected in the report")
    if not report.get("mitre"):
        evidence.append("No MITRE mapping in the report")
    if len(timeline) == 1:
        evidence.append("Single correlated event")
    if timeline and all((event.get("event_source") or "").lower() in {"ossec", "wazuh"} for event in timeline):
        evidence.append("Operational monitoring event source")
    if "confidence" in breakdown:
        evidence.append(f"AI confidence contribution: {breakdown['confidence']}")
    if not evidence:
        evidence.append("Assessment is based on the report evidence shown on this page")

    return {
        "classification": classification(report),
        "confidence": risk.get("confidence", breakdown.get("confidence", "Not available")),
        "risk_score": risk_score(report),
        "risk_level": risk_level(report),
        "breakdown": breakdown,
        "evidence": evidence,
        "ioc": ioc,
        "timeline": timeline,
        "pipeline": report.get("pipeline") if isinstance(report.get("pipeline"), dict) else {},
    }


def build_metrics(reports: list[dict[str, Any]], limit: int = 5) -> dict[str, Any]:
    """Aggregate all report JSON fields needed by the dashboard without synthetic data."""
    risks: Counter[str] = Counter()
    classes: Counter[str] = Counter()
    hosts: Counter[str] = Counter()
    mitre: Counter[str] = Counter()
    iocs: Counter[str] = Counter()
    processes: Counter[str] = Counter()
    dates: Counter[str] = Counter()

    for report in reports:
        risks[risk_level(report).title()] += 1
        classes[classification(report)] += 1
        hostname = report.get("hostname")
        if isinstance(hostname, str) and hostname:
            hosts[hostname] += 1
        for entry in report.get("mitre", []) or []:
            label = (entry.get("id") or entry.get("technique") or entry.get("name")) if isinstance(entry, dict) else entry
            if label:
                mitre[str(label)] += 1
        ioc = report.get("ioc")
        if isinstance(ioc, dict):
            for category, values in ioc.items():
                if isinstance(values, list):
                    iocs.update(f"{category}: {value}" for value in values if value)
            if isinstance(ioc.get("processes"), list):
                processes.update(str(value) for value in ioc["processes"] if value)
        for event in report.get("timeline", []) or []:
            if isinstance(event, dict) and event.get("process_name"):
                processes[str(event["process_name"])] += 1
        timestamp = str(report.get("start_time") or report.get("analysis_metadata", {}).get("generated_at", ""))
        if timestamp:
            dates[timestamp[:10]] += 1

    def top(counter: Counter[str]) -> list[dict[str, Any]]:
        return [{"value": key, "count": value} for key, value in counter.most_common(limit)]

    highest = max(reports, key=risk_score, default=None)
    total_score = sum(risk_score(report) for report in reports)
    known_classifications = (
        "Normal Activity",
        "Administrative Activity",
        "Suspicious Activity",
        "Malicious Activity",
    )
    return {
        "incident_count": len(reports), "risk_distribution": dict(risks),
        "classifications": {
            **{key: classes.get(key, 0) for key in known_classifications},
            "Other": sum(
                count for key, count in classes.items() if key not in known_classifications
            ),
        },
        "average_risk_score": round(total_score / len(reports), 1) if reports else 0,
        "highest_risk_incident": highest, "top_affected_hosts": top(hosts),
        "most_common_mitre": top(mitre), "top_ioc": top(iocs), "most_common_processes": top(processes),
        "incident_timeline": [{"date": key, "count": value} for key, value in sorted(dates.items())],
    }


def management_summary(metrics: dict[str, Any]) -> str:
    """Create a concise Vietnamese, management-friendly summary from aggregate metrics."""
    if not metrics["incident_count"]:
        return "Chưa có báo cáo sự cố để tổng hợp."
    risks = ", ".join(f"{level}: {count}" for level, count in metrics["risk_distribution"].items()) or "chưa có phân loại"
    highest = metrics["highest_risk_incident"] or {}
    sentence = f"Đã ghi nhận {metrics['incident_count']} sự cố. Phân bố rủi ro: {risks}. Điểm rủi ro trung bình là {metrics['average_risk_score']}/100."
    if highest:
        sentence += f" Sự cố có điểm rủi ro cao nhất là {highest.get('incident_id', 'không xác định')} với {risk_score(highest)}/100."
    if metrics["top_affected_hosts"]:
        sentence += f" Máy chủ xuất hiện nhiều nhất là {metrics['top_affected_hosts'][0]['value']}."
    return sentence
