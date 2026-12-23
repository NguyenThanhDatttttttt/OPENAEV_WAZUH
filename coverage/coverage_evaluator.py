import json
from pathlib import Path

COVERAGE_DIR = Path(
    r"C:\Users\Nguyen Thanh Dat\Documents\AN TOAN THONG TIN\NL NGANH ATTT"
    r"\AI-Security-Agent\AI-Security-Agent\CoverageReports"
)

REPORT_DIR = Path(
    r"C:\Users\Nguyen Thanh Dat\Documents\AN TOAN THONG TIN\NL NGANH ATTT"
    r"\AI-Security-Agent\AI-Security-Agent\reports"
)

EXECUTED_FILE = COVERAGE_DIR / "executed_techniques.json"
OUTPUT_FILE = COVERAGE_DIR / "coverage_report.json"


def load_json(file_path: Path) -> dict:
    with file_path.open(
        "r",
        encoding="utf-8"
    ) as file:
        return json.load(file)


def normalize_technique_id(value) -> str | None:
    if value is None:
        return None

    text = str(value).strip()

    if not text:
        return None

    if ":" in text:
        text = text.split(":", 1)[0].strip()

    text = text.upper()

    if not text.startswith("T"):
        return None

    return text


def load_executed_techniques():
    data = load_json(EXECUTED_FILE)

    techniques = set()
    technique_names = {}

    for item in data.get(
        "executed_techniques",
        []
    ):
        if not isinstance(item, dict):
            continue

        technique_id = normalize_technique_id(
            item.get("technique_id")
        )

        technique_name = item.get(
            "technique_name"
        )

        if not technique_id:
            continue

        techniques.add(
            technique_id
        )

        technique_names[
            technique_id
        ] = technique_name

    return (
        data,
        techniques,
        technique_names
    )


def extract_report_techniques(
    report: dict
) -> tuple[set[str], dict[str, set[str]]]:
    detected = set()

    sources = {
        "incident": set(),
        "analysis": set(),
        "validated_attack_chain": set(),
        "mitre": set(),
    }

    incident = report.get(
        "incident",
        {}
    )

    if isinstance(incident, dict):
        for value in incident.get(
            "mitre_techniques",
            []
        ) or []:
            technique = normalize_technique_id(
                value
            )

            if technique:
                detected.add(technique)
                sources["incident"].add(
                    technique
                )

    analysis = report.get(
        "analysis",
        {}
    )

    if isinstance(analysis, dict):
        for value in analysis.get(
            "detected_techniques",
            []
        ) or []:
            technique = normalize_technique_id(
                value
            )

            if technique:
                detected.add(technique)
                sources["analysis"].add(
                    technique
                )

    validated_attack_chain = report.get(
        "validated_attack_chain",
        []
    )

    if isinstance(
        validated_attack_chain,
        list
    ):
        for step in validated_attack_chain:
            if not isinstance(step, dict):
                continue

            technique = normalize_technique_id(
                step.get("technique")
            )

            if technique:
                detected.add(technique)

                sources[
                    "validated_attack_chain"
                ].add(
                    technique
                )

    mitre_items = report.get(
        "mitre",
        []
    )

    if isinstance(mitre_items, list):
        for item in mitre_items:
            if not isinstance(item, dict):
                continue

            candidates = [
                item.get("technique"),
                item.get("technique_id"),
                item.get("id"),
            ]

            for candidate in candidates:
                technique = normalize_technique_id(
                    candidate
                )

                if technique:
                    detected.add(
                        technique
                    )

                    sources[
                        "mitre"
                    ].add(
                        technique
                    )

    return (
        detected,
        sources
    )


def load_detected_techniques():
    detected_techniques = set()

    technique_sources = {}

    report_results = []

    report_files = sorted(
        REPORT_DIR.glob(
            "INC-*.json"
        )
    )

    print(
        f"[+] Tim thay "
        f"{len(report_files)} report."
    )

    for report_file in report_files:
        try:
            report = load_json(
                report_file
            )

            incident = report.get(
                "incident",
                {}
            )

            techniques, sources = (
                extract_report_techniques(
                    report
                )
            )

            techniques = sorted(
                techniques
            )

            incident_id = None

            if isinstance(
                incident,
                dict
            ):
                incident_id = (
                    incident.get(
                        "incident_id"
                    )
                )

            report_result = {
                "report":
                    report_file.name,

                "incident_id":
                    incident_id,

                "techniques":
                    techniques,

                "technique_sources": {
                    source_name:
                        sorted(source_values)

                    for (
                        source_name,
                        source_values
                    ) in sources.items()

                    if source_values
                },
            }

            report_results.append(
                report_result
            )

            if techniques:
                print(
                    f"\n{report_file.name}"
                )

                for technique_id in techniques:
                    print(
                        f"    {technique_id}"
                    )

                    detected_techniques.add(
                        technique_id
                    )

                    if (
                        technique_id
                        not in technique_sources
                    ):
                        technique_sources[
                            technique_id
                        ] = []

                    technique_sources[
                        technique_id
                    ].append(
                        report_file.name
                    )

        except Exception as error:
            print(
                f"[-] Khong doc duoc "
                f"{report_file.name}: "
                f"{error}"
            )

    return (
        detected_techniques,
        technique_sources,
        report_results
    )


def calculate_coverage(
    executed: set[str],
    detected: set[str]
):
    matched = (
        executed
        & detected
    )

    missing = (
        executed
        - detected
    )

    unexpected = (
        detected
        - executed
    )

    total_executed = len(
        executed
    )

    if total_executed > 0:
        coverage = (
            len(matched)
            / total_executed
        ) * 100
    else:
        coverage = 0.0

    return (
        matched,
        missing,
        unexpected,
        coverage
    )


def create_technique_detail(
    techniques: set[str],
    technique_names: dict,
    technique_sources: dict
) -> list[dict]:
    result = []

    for technique_id in sorted(
        techniques
    ):
        result.append(
            {
                "technique_id":
                    technique_id,

                "technique_name":
                    technique_names.get(
                        technique_id
                    ),

                "reports":
                    technique_sources.get(
                        technique_id,
                        []
                    ),
            }
        )

    return result


def create_coverage_report():
    print(
        "======================================"
    )

    print(
        "        COVERAGE EVALUATOR"
    )

    print(
        "======================================"
    )

    print(
        "\n[1] Doc Executed Techniques "
        "tu OpenAEV..."
    )

    (
        executed_data,
        executed,
        technique_names
    ) = load_executed_techniques()

    print(
        f"[+] Executed Techniques: "
        f"{len(executed)}"
    )

    for technique in sorted(
        executed
    ):
        print(
            f"    {technique}"
            f" - "
            f"{technique_names.get(technique, '')}"
        )

    print(
        "\n[2] Dang doc tat ca "
        "incident reports..."
    )

    (
        detected,
        technique_sources,
        report_results
    ) = load_detected_techniques()

    print(
        "\n[+] Tong so technique "
        "phat hien sau khi loai trung:"
    )

    print(
        f"    {len(detected)}"
    )

    for technique in sorted(
        detected
    ):
        print(
            f"    {technique}"
        )

    print(
        "\n[3] Dang so sanh..."
    )

    (
        matched,
        missing,
        unexpected,
        coverage
    ) = calculate_coverage(
        executed,
        detected
    )

    print(
        "\n======================================"
    )

    print(
        "             KET QUA"
    )

    print(
        "======================================"
    )

    print(
        f"Executed Techniques : "
        f"{len(executed)}"
    )

    print(
        f"Detected Techniques : "
        f"{len(detected)}"
    )

    print(
        f"Matched Techniques  : "
        f"{len(matched)}"
    )

    print(
        f"Missing Techniques  : "
        f"{len(missing)}"
    )

    print(
        f"Unexpected          : "
        f"{len(unexpected)}"
    )

    print(
        f"Coverage            : "
        f"{coverage:.2f}%"
    )

    print(
        "\n--- MATCHED TECHNIQUES ---"
    )

    if matched:
        for technique in sorted(
            matched
        ):
            print(
                f"{technique}"
                f" - "
                f"{technique_names.get(technique, '')}"
            )
    else:
        print(
            "Khong co"
        )

    print(
        "\n--- MISSING TECHNIQUES ---"
    )

    if missing:
        for technique in sorted(
            missing
        ):
            print(
                f"{technique}"
                f" - "
                f"{technique_names.get(technique, '')}"
            )
    else:
        print(
            "Khong co"
        )

    print(
        "\n--- UNEXPECTED TECHNIQUES ---"
    )

    if unexpected:
        for technique in sorted(
            unexpected
        ):
            print(
                technique
            )
    else:
        print(
            "Khong co"
        )

    reports_with_technique = sum(
        1
        for report
        in report_results
        if report.get(
            "techniques"
        )
    )

    reports_without_technique = (
        len(report_results)
        - reports_with_technique
    )

    result = {
        "exercise_name":
            executed_data.get(
                "exercise_name"
            ),

        "total_reports":
            len(report_results),

        "reports_with_technique":
            reports_with_technique,

        "reports_without_technique":
            reports_without_technique,

        "total_executed_techniques":
            len(executed),

        "total_detected_techniques":
            len(detected),

        "total_matched_techniques":
            len(matched),

        "total_missing_techniques":
            len(missing),

        "total_unexpected_techniques":
            len(unexpected),

        "coverage_percent":
            round(
                coverage,
                2
            ),

        "executed_techniques":
            sorted(
                executed
            ),

        "detected_techniques":
            sorted(
                detected
            ),

        "matched_techniques":
            sorted(
                matched
            ),

        "missing_techniques":
            sorted(
                missing
            ),

        "unexpected_techniques":
            sorted(
                unexpected
            ),

        "matched_details":
            create_technique_detail(
                matched,
                technique_names,
                technique_sources
            ),

        "missing_details":
            create_technique_detail(
                missing,
                technique_names,
                technique_sources
            ),

        "unexpected_details":
            create_technique_detail(
                unexpected,
                technique_names,
                technique_sources
            ),

        "technique_sources":
            technique_sources,

        "reports":
            report_results,
    }

    COVERAGE_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    with OUTPUT_FILE.open(
        "w",
        encoding="utf-8"
    ) as file:
        json.dump(
            result,
            file,
            indent=4,
            ensure_ascii=False
        )

    print(
        "\n[4] Da tao Coverage Report:"
    )

    print(
        OUTPUT_FILE
    )


if __name__ == "__main__":
    create_coverage_report()