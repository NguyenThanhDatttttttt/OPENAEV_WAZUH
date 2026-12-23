"""Build a compact Sigma dictionary for ATT&CK technique mapping."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import yaml


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SIGMA_ROOT = PROJECT_ROOT / "data" / "sigma" / "rules"
OUTPUT_FILE = PROJECT_ROOT / "data" / "sigma_dictionary.json"

ALLOWED_LEVELS = {"medium", "high", "critical"}
ALLOWED_STATUSES = {"stable", "test"}
ALLOWED_CATEGORIES = {
    "process_creation",
    "registry_event",
    "file_event",
    "network_connection",
    "ps_script",
    "ps_module",
    "driver_load",
    "image_load",
    "dns_query",
}

TACTIC_TAGS = {
    "attack.reconnaissance",
    "attack.resource_development",
    "attack.initial_access",
    "attack.execution",
    "attack.persistence",
    "attack.privilege_escalation",
    "attack.defense_evasion",
    "attack.credential_access",
    "attack.discovery",
    "attack.lateral_movement",
    "attack.collection",
    "attack.command_and_control",
    "attack.exfiltration",
    "attack.impact",
}

TECHNIQUE_RE = re.compile(r"^attack\.t\d{4}(?:\.\d{3})?$", re.IGNORECASE)


def normalize_attack_tag(tag: str) -> str:
    return tag.removeprefix("attack.").upper()


def extract_attack_tags(tags: list[str]) -> tuple[list[str], list[str]]:
    techniques: set[str] = set()
    tactics: set[str] = set()

    for raw_tag in tags:
        tag = str(raw_tag).strip().lower()

        if TECHNIQUE_RE.match(tag):
            techniques.add(normalize_attack_tag(tag))
        elif tag in TACTIC_TAGS:
            tactics.add(tag.removeprefix("attack.").replace("_", " ").title())

    return sorted(techniques), sorted(tactics)


def flatten_detection(
    value: Any,
    prefix: str = "",
) -> list[dict[str, str]]:
    patterns: list[dict[str, str]] = []

    if isinstance(value, dict):
        for key, child in value.items():
            key_text = str(key)
            field, *modifiers = key_text.split("|")
            modifier = "|".join(modifiers)
            child_prefix = field if not prefix else f"{prefix}.{field}"

            if isinstance(child, (dict, list)):
                patterns.extend(flatten_detection(child, child_prefix))
            else:
                patterns.append(
                    {
                        "field": field,
                        "modifier": modifier,
                        "value": str(child),
                    }
                )

    elif isinstance(value, list):
        for child in value:
            if isinstance(child, (dict, list)):
                patterns.extend(flatten_detection(child, prefix))
            elif prefix:
                field, *modifiers = prefix.split("|")
                patterns.append(
                    {
                        "field": field.split(".")[-1],
                        "modifier": "|".join(modifiers),
                        "value": str(child),
                    }
                )

    return patterns


def extract_patterns(detection: dict[str, Any]) -> list[dict[str, str]]:
    patterns: list[dict[str, str]] = []

    for key, value in detection.items():
        if key == "condition":
            continue

        patterns.extend(flatten_detection(value))

    unique: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()

    for pattern in patterns:
        item = (
            pattern["field"].lower(),
            pattern["modifier"].lower(),
            pattern["value"],
        )

        if item in seen:
            continue

        seen.add(item)
        unique.append(pattern)

    return unique


def is_useful_rule(rule: dict[str, Any]) -> bool:
    level = str(rule.get("level", "")).lower()
    status = str(rule.get("status", "stable")).lower()

    if level not in ALLOWED_LEVELS:
        return False

    if status not in ALLOWED_STATUSES:
        return False

    logsource = rule.get("logsource") or {}
    category = str(logsource.get("category", "")).lower()

    if category not in ALLOWED_CATEGORIES:
        return False

    tags = [str(tag) for tag in rule.get("tags", [])]
    techniques, _ = extract_attack_tags(tags)

    if not techniques:
        return False

    detection = rule.get("detection")

    if not isinstance(detection, dict):
        return False

    patterns = extract_patterns(detection)

    # A rule with no concrete detection values is not useful for local matching.
    if not patterns:
        return False

    return True


def build_dictionary() -> dict[str, Any]:
    rules: list[dict[str, Any]] = []
    skipped = 0

    for path in SIGMA_ROOT.rglob("*.yml"):
        try:
            raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        except Exception:
            skipped += 1
            continue

        if not isinstance(raw, dict) or not is_useful_rule(raw):
            skipped += 1
            continue

        tags = [str(tag) for tag in raw.get("tags", [])]
        techniques, tactics = extract_attack_tags(tags)
        detection = raw.get("detection") or {}
        patterns = extract_patterns(detection)
        logsource = raw.get("logsource") or {}

        rules.append(
            {
                "id": raw.get("id"),
                "title": raw.get("title"),
                "status": str(raw.get("status", "stable")).lower(),
                "level": str(raw.get("level", "medium")).lower(),
                "description": raw.get("description"),
                "category": str(logsource.get("category", "")).lower(),
                "product": str(logsource.get("product", "")).lower(),
                "service": str(logsource.get("service", "")).lower(),
                "techniques": techniques,
                "tactics": tactics,
                "condition": str(detection.get("condition", "")),
                "patterns": patterns,
                "pattern_count": len(patterns),
                "source_file": str(path.relative_to(PROJECT_ROOT)),
            }
        )

    rules.sort(key=lambda item: (item["level"], item["title"] or ""))

    return {
        "metadata": {
            "source": "SigmaHQ rules",
            "rule_count": len(rules),
            "skipped_count": skipped,
            "allowed_levels": sorted(ALLOWED_LEVELS),
            "allowed_statuses": sorted(ALLOWED_STATUSES),
            "allowed_categories": sorted(ALLOWED_CATEGORIES),
        },
        "rules": rules,
    }


def main() -> None:
    if not SIGMA_ROOT.exists():
        raise FileNotFoundError(f"Sigma rules directory not found: {SIGMA_ROOT}")

    dictionary = build_dictionary()
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_FILE.write_text(
        json.dumps(dictionary, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    metadata = dictionary["metadata"]
    print(f"Rules extracted: {metadata['rule_count']}")
    print(f"Rules skipped  : {metadata['skipped_count']}")
    print(f"Saved to       : {OUTPUT_FILE.relative_to(PROJECT_ROOT)}")


if __name__ == "__main__":
    main()