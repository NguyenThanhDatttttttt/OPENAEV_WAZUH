from __future__ import annotations

import json
from pathlib import Path
from typing import Any

INPUT_FILE = Path("data/enterprise-attack.json")
OUTPUT_FILE = Path("data/mitre_dictionary.json")


def get_external_id(obj: dict[str, Any]) -> str | None:
    for reference in obj.get("external_references", []):
        if not isinstance(reference, dict):
            continue
        external_id = reference.get("external_id")
        if isinstance(external_id, str) and external_id.startswith("T"):
            return external_id.upper()
    return None


def extract_tactics(obj: dict[str, Any]) -> list[str]:
    tactics: set[str] = set()
    for phase in obj.get("kill_chain_phases", []):
        if not isinstance(phase, dict):
            continue
        if phase.get("kill_chain_name") != "mitre-attack":
            continue
        phase_name = phase.get("phase_name")
        if isinstance(phase_name, str):
            tactics.add(phase_name.replace("-", " ").title())
    return sorted(tactics)


def main() -> None:
    if not INPUT_FILE.exists():
        raise FileNotFoundError(f"MITRE ATT&CK file not found: {INPUT_FILE}")

    raw = json.loads(INPUT_FILE.read_text(encoding="utf-8"))
    techniques: dict[str, dict[str, Any]] = {}

    for obj in raw.get("objects", []):
        if not isinstance(obj, dict):
            continue
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") is True or obj.get("x_mitre_deprecated") is True:
            continue

        technique_id = get_external_id(obj)
        if not technique_id:
            continue

        techniques[technique_id] = {
            "id": technique_id,
            "name": obj.get("name"),
            "description": obj.get("description", ""),
            "tactics": extract_tactics(obj),
            "platforms": sorted({str(v) for v in obj.get("x_mitre_platforms", []) if v}),
            "data_sources": sorted({str(v) for v in obj.get("x_mitre_data_sources", []) if v}),
            "is_subtechnique": bool(obj.get("x_mitre_is_subtechnique", False)),
            "stix_id": obj.get("id"),
        }

    output = {
        "source": "MITRE ATT&CK Enterprise",
        "technique_count": len(techniques),
        "techniques": dict(sorted(techniques.items())),
    }

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_FILE.write_text(
        json.dumps(output, indent=4, ensure_ascii=False),
        encoding="utf-8",
    )

    print(f"Techniques extracted: {len(techniques)}")
    print(f"Saved to: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
