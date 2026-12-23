"""Build deterministic incident reports from pipeline outputs."""

from __future__ import annotations

import json
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from config import GEMINI_MODEL


class ReportAgent:
    """Build and persist a deterministic incident report."""

    def __init__(self, output_directory: str | Path = "reports") -> None:
        self.output_directory = Path(output_directory)

    def build_report(
        self,
        incident: dict[str, Any],
        analysis: dict[str, Any],
        risk: dict[str, Any],
    ) -> dict[str, Any]:
        """Build a report dictionary and save it to disk."""
        incident_id = self._incident_id(incident)

        report = {
            "analysis_metadata": {
                "generator": "AI Security Agent",
                "model": GEMINI_MODEL,
                "pipeline_version": "2.0",
                "generated_at": datetime.now(timezone.utc).isoformat(),
            },
            "pipeline": {
                "parser": "success",
                "normalizer": "success",
                "correlation": "success",
                "gemini": "success",
                "risk": "success",
                "report": "success",
            },
            "incident": {
                "incident_id": incident_id,
                "start_time": deepcopy(incident.get("start_time")),
                "end_time": deepcopy(incident.get("end_time")),
                "hostname": deepcopy(incident.get("hostname")),
                "username": deepcopy(incident.get("username")),
                "event_count": deepcopy(incident.get("event_count", 0)),
                "severity": deepcopy(incident.get("severity")),
                "correlation_score": deepcopy(
                    incident.get("correlation_score", 0)
                ),
                "correlation_confidence": deepcopy(
                    incident.get("correlation_confidence", "low")
                ),
                "processes": deepcopy(incident.get("processes", [])),
                "mitre_techniques": deepcopy(
                    incident.get("mitre_techniques", [])
                ),
                "mitre_tactics": deepcopy(
                    incident.get("mitre_tactics", [])
                ),
            },
            "classification": deepcopy(
                analysis.get("activity_classification")
            ),
            "summary": deepcopy(analysis.get("attack_summary", {})),
            "timeline": deepcopy(incident.get("timeline", [])),
            "process_tree": deepcopy(incident.get("process_tree", [])),
            "correlation_attack_chain": deepcopy(
                incident.get("attack_chain", [])
            ),
            "validated_attack_chain": deepcopy(
                analysis.get("attack_chain", [])
            ),
            "risk": deepcopy(risk),
            "mitre": self._build_mitre_entries(incident, analysis),
            "ioc": deepcopy(analysis.get("ioc", {})),
            "affected_assets": deepcopy(
                analysis.get("affected_assets", [])
            ),
            "recommendations": deepcopy(
                analysis.get("recommended_actions", [])
            ),
        }

        self.output_directory.mkdir(parents=True, exist_ok=True)
        report_path = self.output_directory / f"{incident_id}.json"

        with report_path.open("w", encoding="utf-8") as file:
            json.dump(report, file, ensure_ascii=False, indent=4)

        return report

    def _incident_id(self, incident: dict[str, Any]) -> str:
        """Return the incident identifier used for the report file name."""
        incident_id = incident.get("incident_id")

        if not isinstance(incident_id, str) or not incident_id.strip():
            raise ValueError(
                "incident must contain a non-empty incident_id"
            )

        return incident_id.strip()

    def _build_mitre_entries(
        self,
        incident: dict[str, Any],
        analysis: dict[str, Any],
    ) -> list[dict[str, str | None]]:
        """Merge MITRE data into stable tactic-technique entries."""
        entries: list[dict[str, str | None]] = []
        seen: set[tuple[str | None, str | None, str | None]] = set()

        attack_chains = [
            incident.get("attack_chain"),
            analysis.get("attack_chain"),
        ]

        for attack_chain in attack_chains:
            if not isinstance(attack_chain, list):
                continue

            for step in attack_chain:
                if not isinstance(step, dict):
                    continue

                tactic = self._clean_string(step.get("tactic"))
                technique = self._clean_string(step.get("technique"))
                name = self._clean_string(step.get("name"))

                key = (tactic, technique, name)
                if key == (None, None, None) or key in seen:
                    continue

                seen.add(key)
                entries.append(
                    {
                        "tactic": tactic,
                        "technique": technique,
                        "name": name,
                    }
                )

        for technique in self._string_list(
            incident.get("mitre_techniques")
        ):
            key = (None, technique, None)
            if key not in seen:
                seen.add(key)
                entries.append(
                    {
                        "tactic": None,
                        "technique": technique,
                        "name": None,
                    }
                )

        for tactic in self._string_list(analysis.get("mitre_tactics")):
            key = (tactic, None, None)
            if key not in seen:
                seen.add(key)
                entries.append(
                    {
                        "tactic": tactic,
                        "technique": None,
                        "name": None,
                    }
                )

        return entries

    def _string_list(self, value: Any) -> list[str]:
        """Return normalized unique strings from a list."""
        if not isinstance(value, list):
            return []

        result: list[str] = []
        seen: set[str] = set()

        for item in value:
            text = self._clean_string(item)
            if text is not None and text not in seen:
                seen.add(text)
                result.append(text)

        return result

    def _clean_string(self, value: Any) -> str | None:
        """Return a non-empty normalized string."""
        if not isinstance(value, str):
            return None

        text = value.strip()
        return text or None