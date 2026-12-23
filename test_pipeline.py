"""Run the complete AI Security Agent pipeline for testing."""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any

from agents.correlation_agent import CorrelationAgent
from agents.gemini_agent import GeminiAgent
from agents.normalizer_agent import NormalizerAgent
from agents.parser_agent import ParserAgent
from agents.report_agent import ReportAgent
from agents.risk_agent import RiskAgent
from agents.technique_mapper_agent import TechniqueMapperAgent

LOGGER = logging.getLogger(__name__)

LOG_FILE = Path("logs/alerts.json")
REPORT_DIRECTORY = Path("reports")

MAX_INCIDENTS_TO_ANALYZE: int | None = None

CORRELATION_WINDOW_MINUTES = 10
MAX_INCIDENT_DURATION_MINUTES = 20
CORRELATION_MINIMUM_SCORE = 55

PRINT_NORMALIZED_EVENTS = 3
PRINT_MAPPED_EVENTS = 5
PRINT_INCIDENT_SUMMARY = True

ENABLE_GEMINI = os.getenv(
    "ENABLE_GEMINI",
    "false"
).strip().lower() in {
    "1",
    "true",
    "yes",
    "on",
}


def print_json(title: str, value: Any) -> None:
    print("\n" + "=" * 60)
    print(title)
    print("=" * 60)
    print(
        json.dumps(
            value,
            indent=4,
            ensure_ascii=False,
            default=str,
        )
    )


def load_and_normalize_events() -> list[dict[str, Any]]:
    parser = ParserAgent()
    normalizer = NormalizerAgent()

    alerts = parser.load_logs(LOG_FILE)

    LOGGER.info(
        "Loaded %d raw alert(s) from %s",
        len(alerts),
        LOG_FILE,
    )

    normalized_events: list[dict[str, Any]] = []
    failed_normalizations = 0

    for index, alert in enumerate(alerts, start=1):
        try:
            event = normalizer.normalize(alert)
        except Exception as error:
            failed_normalizations += 1

            LOGGER.exception(
                "Failed to normalize alert #%d: %s",
                index,
                error,
            )
            continue

        if not isinstance(event, dict):
            failed_normalizations += 1

            LOGGER.warning(
                "Normalizer returned a non-dictionary for alert #%d",
                index,
            )
            continue

        normalized_events.append(event)

    LOGGER.info(
        "Normalized %d event(s); %d normalization failure(s)",
        len(normalized_events),
        failed_normalizations,
    )

    for index, event in enumerate(
        normalized_events[:PRINT_NORMALIZED_EVENTS],
        start=1,
    ):
        print_json(
            f"Normalized Event #{index}",
            event,
        )

    print("\n" + "=" * 60)
    print("Parser / Normalizer Summary")
    print("=" * 60)
    print(f"Raw alerts             : {len(alerts)}")
    print(f"Normalized events      : {len(normalized_events)}")
    print(f"Normalization failures : {failed_normalizations}")

    return normalized_events


def map_techniques(
    normalized_events: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    mapper = TechniqueMapperAgent()

    mapped_events = mapper.map_events(
        normalized_events
    )

    detected_events = [
        event
        for event in mapped_events
        if event.get("technique_detected") is True
    ]

    excluded_events = [
        event
        for event in mapped_events
        if event.get("mapping_method")
        in {
            "excluded_benign_event",
            "excluded_noise",
        }
    ]

    LOGGER.info(
        "Technique mapping completed: %d/%d event(s) mapped; "
        "%d benign/noise event(s) excluded",
        len(detected_events),
        len(mapped_events),
        len(excluded_events),
    )

    for index, event in enumerate(
        detected_events[:PRINT_MAPPED_EVENTS],
        start=1,
    ):
        print_json(
            f"MITRE-Mapped Event #{index}",
            event,
        )

    print("\n" + "=" * 60)
    print("MITRE Mapping Summary")
    print("=" * 60)
    print(f"Input events          : {len(normalized_events)}")
    print(f"Mapped events         : {len(mapped_events)}")
    print(f"Technique detected    : {len(detected_events)}")
    print(f"Benign/noise excluded : {len(excluded_events)}")

    return mapped_events


def correlate_events(
    mapped_events: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    correlator = CorrelationAgent(
        time_window_minutes=CORRELATION_WINDOW_MINUTES,
        maximum_incident_duration_minutes=MAX_INCIDENT_DURATION_MINUTES,
        minimum_score=CORRELATION_MINIMUM_SCORE,
    )

    incidents = correlator.correlate(
        mapped_events
    )

    LOGGER.info(
        "Generated %d correlated incident(s)",
        len(incidents),
    )

    print("\n" + "=" * 60)
    print("Correlation Summary")
    print("=" * 60)

    print(
        f"Input events          : "
        f"{len(mapped_events)}"
    )

    print(
        f"Correlation window    : "
        f"{CORRELATION_WINDOW_MINUTES} minute(s)"
    )

    print(
        f"Max incident duration : "
        f"{MAX_INCIDENT_DURATION_MINUTES} minute(s)"
    )

    print(
        f"Minimum score         : "
        f"{CORRELATION_MINIMUM_SCORE}"
    )

    print(
        f"Created incidents     : "
        f"{len(incidents)}"
    )

    if incidents:
        event_counts = [
            int(
                incident.get(
                    "event_count",
                    0,
                )
                or 0
            )
            for incident in incidents
        ]

        singleton_count = sum(
            1
            for count in event_counts
            if count == 1
        )

        multi_event_count = sum(
            1
            for count in event_counts
            if count > 1
        )

        maximum_events = max(event_counts)

        average_events = (
            sum(event_counts)
            / len(event_counts)
        )

        print(
            f"Singleton incidents   : "
            f"{singleton_count}"
        )

        print(
            f"Multi-event incidents : "
            f"{multi_event_count}"
        )

        print(
            f"Largest incident      : "
            f"{maximum_events} event(s)"
        )

        print(
            f"Average events        : "
            f"{average_events:.2f}"
        )

    if PRINT_INCIDENT_SUMMARY:
        print("\n" + "-" * 60)
        print("Incident Distribution")
        print("-" * 60)

        for incident in incidents:
            incident_id = incident.get(
                "incident_id",
                "UNKNOWN",
            )

            event_count = incident.get(
                "event_count",
                0,
            )

            duration = incident.get(
                "duration_seconds"
            )

            severity = incident.get(
                "severity",
                "unknown",
            )

            confidence = incident.get(
                "correlation_confidence",
                "unknown",
            )

            techniques = (
                incident.get(
                    "mitre_techniques"
                )
                or []
            )

            processes = (
                incident.get(
                    "processes"
                )
                or []
            )

            print(
                f"{incident_id}: "
                f"{event_count} event(s) | "
                f"{duration} sec | "
                f"severity={severity} | "
                f"confidence={confidence} | "
                f"MITRE={techniques} | "
                f"processes={processes}"
            )

    sample_incident = next(
        (
            incident
            for incident in incidents
            if incident.get(
                "event_count",
                0,
            ) > 1
        ),
        incidents[0] if incidents else None,
    )

    if sample_incident is not None:
        print_json(
            "Sample Correlated Incident",
            sample_incident,
        )

    return incidents


def should_analyze_incident(
    incident: dict[str, Any],
) -> bool:
    event_count = int(
        incident.get(
            "event_count",
            0,
        )
        or 0
    )

    techniques = (
        incident.get(
            "mitre_techniques"
        )
        or []
    )

    processes = (
        incident.get(
            "processes"
        )
        or []
    )

    severity = str(
        incident.get(
            "severity",
            "",
        )
        or ""
    ).lower()

    attack_chain = (
        incident.get(
            "attack_chain"
        )
        or []
    )

    if techniques:
        return True

    if event_count >= 2:
        return True

    if (
        severity in {
            "high",
            "critical",
        }
        and processes
    ):
        return True

    for step in attack_chain:
        if not isinstance(step, dict):
            continue

        technique = step.get(
            "technique"
        )

        stage = step.get(
            "stage"
        )

        process = step.get(
            "process"
        )

        if technique:
            return True

        if (
            stage
            and stage != "Unknown"
            and process
        ):
            return True

    return False


def select_incidents_for_analysis(
    incidents: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    selected = [
        incident
        for incident in incidents
        if should_analyze_incident(
            incident
        )
    ]

    if MAX_INCIDENTS_TO_ANALYZE is not None:
        selected = selected[
            :MAX_INCIDENTS_TO_ANALYZE
        ]

    return selected


def build_fallback_analysis(
    incident: dict[str, Any],
    reason: str,
) -> dict[str, Any]:
    techniques = (
        incident.get(
            "mitre_techniques"
        )
        or []
    )

    tactics = (
        incident.get(
            "mitre_tactics"
        )
        or []
    )

    event_count = incident.get(
        "event_count",
        0,
    )

    confidence = incident.get(
        "correlation_confidence"
    )

    correlation_score = incident.get(
        "correlation_average_score"
    )

    technique_text = (
        ", ".join(
            str(item)
            for item in techniques
        )
        if techniques
        else "No MITRE ATT&CK technique was confirmed."
    )

    summary = (
        f"Rule-based analysis of "
        f"{event_count} correlated event(s). "
        f"Mapped MITRE ATT&CK techniques: "
        f"{technique_text}"
    )

    attack_chain = (
        incident.get(
            "attack_chain"
        )
        or []
    )

    validated_chain = []

    for step in attack_chain:
        if not isinstance(
            step,
            dict,
        ):
            continue

        stage = step.get(
            "stage"
        )

        technique = step.get(
            "technique"
        )

        process = step.get(
            "process"
        )

        if (
            stage == "Unknown"
            and technique is None
            and process is None
        ):
            continue

        validated_chain.append(
            step
        )

    classification = (
        "Suspicious Activity"
        if techniques
        else "Security Event"
    )

    return {
        "analysis_mode": "rule_based",
        "ai_enabled": ENABLE_GEMINI,
        "ai_status": (
            "disabled"
            if not ENABLE_GEMINI
            else "fallback"
        ),
        "ai_error": reason,
        "incident_summary": summary,
        "activity_classification": classification,
        "detected_techniques": techniques,
        "detected_tactics": tactics,
        "attack_chain": validated_chain,
        "key_evidence": (
            incident.get("evidence")
            or []
        ),
        "correlation_confidence": confidence,
        "correlation_score": correlation_score,
        "ai_confidence": None,
        "recommendations": [
            "Review the correlated source events.",
            "Validate mapped MITRE ATT&CK techniques against process, command-line, file, registry, and network evidence.",
            "Escalate incidents with high-confidence MITRE techniques or suspicious process relationships.",
        ],
    }


def analyze_incidents(
    incidents: list[dict[str, Any]],
) -> tuple[int, int, int, int]:
    gemini_agent = (
        GeminiAgent()
        if ENABLE_GEMINI
        else None
    )

    risk_agent = RiskAgent()

    report_agent = ReportAgent(
        output_directory=REPORT_DIRECTORY
    )

    successful_reports = 0
    ai_analyses = 0
    fallback_analyses = 0

    selected_incidents = (
        select_incidents_for_analysis(
            incidents
        )
    )

    filtered_count = (
        len(incidents)
        - len(selected_incidents)
    )

    print("\n" + "=" * 60)
    print("Incident Filter")
    print("=" * 60)

    print(
        f"Correlated incidents : "
        f"{len(incidents)}"
    )

    print(
        f"Selected incidents   : "
        f"{len(selected_incidents)}"
    )

    print(
        f"Filtered incidents   : "
        f"{filtered_count}"
    )

    if ENABLE_GEMINI:
        LOGGER.info(
            "Gemini analysis is ENABLED"
        )
    else:
        LOGGER.info(
            "Gemini analysis is DISABLED; "
            "using rule-based fallback"
        )

    for incident in selected_incidents:
        incident_id = incident.get(
            "incident_id",
            "<unknown>",
        )

        LOGGER.info(
            "Analyzing incident %s",
            incident_id,
        )

        analysis: dict[str, Any]

        if gemini_agent is None:
            analysis = build_fallback_analysis(
                incident,
                reason=(
                    "Gemini analysis disabled "
                    "by configuration"
                ),
            )

            fallback_analyses += 1

        else:
            try:
                analysis = (
                    gemini_agent.analyze_incident(
                        incident
                    )
                )

                analysis[
                    "analysis_mode"
                ] = "gemini"

                analysis[
                    "ai_enabled"
                ] = True

                analysis[
                    "ai_status"
                ] = "success"

                ai_analyses += 1

            except Exception as error:
                LOGGER.warning(
                    "Gemini unavailable for incident %s; "
                    "using fallback: %s",
                    incident_id,
                    error,
                )

                analysis = (
                    build_fallback_analysis(
                        incident,
                        reason=str(error),
                    )
                )

                fallback_analyses += 1

        try:
            risk = (
                risk_agent.calculate_risk(
                    incident=incident,
                    analysis=analysis,
                )
            )

            report = (
                report_agent.build_report(
                    incident=incident,
                    analysis=analysis,
                    risk=risk,
                )
            )

        except Exception as error:
            LOGGER.exception(
                "Risk/report generation failed "
                "for incident %s: %s",
                incident_id,
                error,
            )
            continue

        successful_reports += 1

        report_incident = report.get(
            "incident",
            {},
        )

        if isinstance(
            report_incident,
            dict,
        ):
            report_incident_id = (
                report_incident.get(
                    "incident_id"
                )
                or incident_id
            )
        else:
            report_incident_id = (
                incident_id
            )

        report_path = (
            REPORT_DIRECTORY
            / f"{report_incident_id}.json"
        )

        print(
            f"Saved report: "
            f"{report_path}"
        )

    return (
        successful_reports,
        ai_analyses,
        fallback_analyses,
        filtered_count,
    )


def print_pipeline_summary(
    normalized_events: list[dict[str, Any]],
    mapped_events: list[dict[str, Any]],
    incidents: list[dict[str, Any]],
    successful_reports: int,
    ai_analyses: int,
    fallback_analyses: int,
    filtered_incidents: int,
) -> None:
    mapped_event_count = sum(
        1
        for event in mapped_events
        if event.get(
            "technique_detected"
        ) is True
    )

    excluded_event_count = sum(
        1
        for event in mapped_events
        if event.get(
            "mapping_method"
        )
        in {
            "excluded_benign_event",
            "excluded_noise",
        }
    )

    singleton_incidents = sum(
        1
        for incident in incidents
        if incident.get(
            "event_count",
            0,
        ) == 1
    )

    multi_event_incidents = sum(
        1
        for incident in incidents
        if incident.get(
            "event_count",
            0,
        ) > 1
    )

    incident_event_counts = [
        int(
            incident.get(
                "event_count",
                0,
            )
            or 0
        )
        for incident in incidents
    ]

    largest_incident = (
        max(incident_event_counts)
        if incident_event_counts
        else 0
    )

    selected_incidents = (
        len(incidents)
        - filtered_incidents
    )

    print("\n" + "=" * 60)
    print("Pipeline Summary")
    print("=" * 60)

    print(
        f"Raw input file        : "
        f"{LOG_FILE}"
    )

    print(
        f"Gemini enabled        : "
        f"{ENABLE_GEMINI}"
    )

    print(
        f"Normalized events     : "
        f"{len(normalized_events)}"
    )

    print(
        f"MITRE-mapped events   : "
        f"{mapped_event_count}"
    )

    print(
        f"Excluded noise events : "
        f"{excluded_event_count}"
    )

    print(
        f"Correlated incidents  : "
        f"{len(incidents)}"
    )

    print(
        f"Singleton incidents   : "
        f"{singleton_incidents}"
    )

    print(
        f"Multi-event incidents : "
        f"{multi_event_incidents}"
    )

    print(
        f"Largest incident      : "
        f"{largest_incident} events"
    )

    print(
        f"Selected incidents    : "
        f"{selected_incidents}"
    )

    print(
        f"Filtered incidents    : "
        f"{filtered_incidents}"
    )

    print(
        f"Reports generated     : "
        f"{successful_reports}"
    )

    print(
        f"Gemini analyses       : "
        f"{ai_analyses}"
    )

    print(
        f"Fallback analyses     : "
        f"{fallback_analyses}"
    )


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(levelname)s:%(name)s:%(message)s",
    )

    if not LOG_FILE.exists():
        raise FileNotFoundError(
            f"Input log file does not exist: {LOG_FILE}"
        )

    normalized_events = (
        load_and_normalize_events()
    )

    if not normalized_events:
        LOGGER.warning(
            "No normalized events available; stopping pipeline"
        )
        return

    mapped_events = (
        map_techniques(
            normalized_events
        )
    )

    if not mapped_events:
        LOGGER.warning(
            "No mapped events available; stopping pipeline"
        )
        return

    incidents = correlate_events(
        mapped_events
    )

    if not incidents:
        LOGGER.warning(
            "No correlated incidents available; stopping pipeline"
        )
        return

    (
        successful_reports,
        ai_analyses,
        fallback_analyses,
        filtered_incidents,
    ) = analyze_incidents(
        incidents
    )

    print_pipeline_summary(
        normalized_events=normalized_events,
        mapped_events=mapped_events,
        incidents=incidents,
        successful_reports=successful_reports,
        ai_analyses=ai_analyses,
        fallback_analyses=fallback_analyses,
        filtered_incidents=filtered_incidents,
    )
    import agents.technique_mapper_agent as mapper_module

    print("\n========== MAPPER DEBUG ==========")
    print("Mapper file:")
    print(mapper_module.__file__)

    print(
        "MIN_SIGMA_CONFIDENCE:",
        TechniqueMapperAgent.MIN_SIGMA_CONFIDENCE
    )

    print(
        "MAX_SIGMA_MATCHES:",
        TechniqueMapperAgent.MAX_SIGMA_MATCHES
    )

    print(
        "MAX_TECHNIQUES_PER_EVENT:",
        TechniqueMapperAgent.MAX_TECHNIQUES_PER_EVENT
    )
    print("==================================\n")


if __name__ == "__main__":
    main()