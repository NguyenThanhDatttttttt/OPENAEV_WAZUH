import json
import time
from typing import Any, Literal, TypedDict, cast

from google import genai
from google.genai import errors
from google.genai import types

from config import GEMINI_API_KEY, GEMINI_MODEL


ActivityClassification = Literal[
    "Normal Activity",
    "Administrative Activity",
    "Suspicious Activity",
    "Malicious Activity",
]
RiskLevel = Literal["Low", "Medium", "High", "Critical"]


class AttackSummary(TypedDict):
    """Short human-readable incident summary."""

    title: str
    description: str


class AttackChainStep(TypedDict):
    """One evidence-backed MITRE-style step in the attack chain."""

    timestamp: str | None
    tactic: str | None
    technique: str | None
    name: str | None
    process: str | None
    command_line: str | None
    evidence: str | None


class IndicatorsOfCompromise(TypedDict):
    """Indicators extracted only from the supplied incident."""

    processes: list[str]
    files: list[str]
    registry: list[str]
    ips: list[str]
    domains: list[str]
    users: list[str]


class GeminiAnalysis(TypedDict):
    """Validated AI analysis returned to downstream agents."""

    activity_classification: ActivityClassification
    attack_summary: AttackSummary
    attack_chain: list[AttackChainStep]
    mitre_tactics: list[str]
    risk_level: RiskLevel
    confidence: int
    affected_assets: list[str]
    ioc: IndicatorsOfCompromise
    recommended_actions: list[str]


class GeminiAgent:
    """Analyze one correlated Wazuh incident with Gemini."""

    GENERATE_CONTENT_BACKOFF_SECONDS = (1, 2, 4)

    CLASSIFICATIONS = {
        "Normal Activity",
        "Administrative Activity",
        "Suspicious Activity",
        "Malicious Activity",
    }
    RISK_LEVELS = {"Low", "Medium", "High", "Critical"}

    TOP_LEVEL_KEYS = {
        "activity_classification",
        "attack_summary",
        "attack_chain",
        "mitre_tactics",
        "risk_level",
        "confidence",
        "affected_assets",
        "ioc",
        "recommended_actions",
    }
    ATTACK_SUMMARY_KEYS = {"title", "description"}
    ATTACK_CHAIN_KEYS = {
        "timestamp",
        "tactic",
        "technique",
        "name",
        "process",
        "command_line",
        "evidence",
    }
    IOC_KEYS = {"processes", "files", "registry", "ips", "domains", "users"}

    def __init__(self, model: str | None = None) -> None:
        """Create a Gemini incident-analysis agent."""
        if not GEMINI_API_KEY:
            raise ValueError("GEMINI_API_KEY is not configured")

        configured_model = model or GEMINI_MODEL
        if not configured_model or not str(configured_model).strip():
            configured_model = "gemini-2.5-flash"

        self.model = str(configured_model).strip()
        self.client = genai.Client(api_key=GEMINI_API_KEY)

    def analyze_incident(self, incident: dict[str, Any]) -> GeminiAnalysis:
        """Analyze a correlated incident and return validated JSON."""
        self._validate_incident_input(incident)
        prompt = self._build_prompt(incident)
        response = self._generate_content_with_retries(prompt)
        analysis = self._parse_and_validate_response(response.text)
        self._validate_consistency(analysis)
        return analysis

    def _generate_content_with_retries(self, prompt: str) -> Any:
        """Call Gemini and retry transient server-side failures."""
        last_error: Exception | None = None
        total_attempts = len(self.GENERATE_CONTENT_BACKOFF_SECONDS) + 1

        for attempt in range(total_attempts):
            try:
                return self.client.models.generate_content(
                    model=self.model,
                    contents=prompt,
                    config=types.GenerateContentConfig(
                        response_mime_type="application/json",
                        temperature=0.1,
                    ),
                )
            except errors.ServerError as error:
                last_error = error
                if attempt == total_attempts - 1:
                    break
                time.sleep(self.GENERATE_CONTENT_BACKOFF_SECONDS[attempt])

        if isinstance(last_error, errors.ServerError):
            detail = (
                f"HTTP {getattr(last_error, 'code', 'unknown')} "
                f"{getattr(last_error, 'status', '')} "
                f"{getattr(last_error, 'message', '')}"
            ).strip()
        else:
            detail = str(last_error or "unknown error")

        raise RuntimeError(
            f"Gemini generate_content failed after {total_attempts} attempts "
            f"for model {self.model!r}: {detail}"
        ) from last_error

    def _build_prompt(self, incident: dict[str, Any]) -> str:
        """Build a strict JSON-only SOC-analysis prompt."""
        incident_json = json.dumps(incident, ensure_ascii=False, indent=2)

        return f"""You are a Senior SOC Analyst analyzing a correlated Wazuh incident.

The incident may contain these correlation-enriched fields:
- timeline: chronologically ordered source events.
- process_tree: parent-child process relationships.
- attack_chain: preliminary deterministic chain created by CorrelationAgent.
- correlation_confidence: confidence in grouping the events.
- severity: severity derived from Wazuh rule levels.

ANALYSIS PRIORITY
1. Treat timeline as the primary evidence source.
2. Use process_tree to determine process ancestry and causal execution links.
3. Treat the supplied attack_chain as a hypothesis, not proven truth. Verify every step against timeline evidence.
4. Use correlation_confidence only to judge whether the events likely belong together. It does not prove maliciousness.
5. Distinguish a single suspicious command from a multi-stage attack chain.

CLASSIFICATION
Classify the incident into exactly one value:
- Normal Activity
- Administrative Activity
- Suspicious Activity
- Malicious Activity

EVIDENCE RULES
- Do not assume every Wazuh or Sysmon event is an attack.
- Use only facts present in the supplied incident.
- Do not invent processes, files, registry keys, users, IP addresses, domains, tactics, techniques, or relationships.
- Map MITRE ATT&CK only when the event evidence supports attacker-like behavior.
- A Wazuh MITRE mapping alone is not enough to prove malicious intent.
- Preserve chronological order in attack_chain.
- Each attack-chain step must include a brief evidence statement tied to the incident.
- Do not duplicate equivalent attack-chain steps.
- IOC lists must contain only literal values observed in the incident.
- affected_assets should contain observed hostnames, agent names, usernames, or IP addresses that are actually affected.

BENIGN CONSISTENCY RULES
For Normal Activity or Administrative Activity:
- attack_chain must be [] unless there is independently suspicious evidence.
- mitre_tactics must be [] unless there is independently suspicious evidence.
- risk_level must be Low, except clearly risky administrative misuse may be Medium.
- recommended_actions may contain monitoring or verification actions, but do not recommend containment without evidence.

SUSPICIOUS/MALICIOUS CONSISTENCY RULES
- Suspicious Activity means evidence is concerning but intent or full compromise is not proven.
- Malicious Activity requires strong evidence of harmful attacker behavior or a coherent attack sequence.
- High or Critical risk requires concrete high-impact evidence, not merely a high Wazuh rule level.
- confidence represents confidence in the analysis conclusion, not correlation confidence.

OUTPUT RULES
- Return only one valid JSON object.
- Do not use Markdown.
- Do not output reasoning outside the JSON.
- Follow the schema exactly and include every key.
- Use empty lists when no list values exist.
- Use null only for nullable fields inside attack_chain.
- confidence must be an integer from 0 to 100.

OUTPUT SCHEMA
{{
  "activity_classification": "Normal Activity",
  "attack_summary": {{
    "title": "",
    "description": ""
  }},
  "attack_chain": [
    {{
      "timestamp": null,
      "tactic": null,
      "technique": null,
      "name": null,
      "process": null,
      "command_line": null,
      "evidence": null
    }}
  ],
  "mitre_tactics": [],
  "risk_level": "Low",
  "confidence": 0,
  "affected_assets": [],
  "ioc": {{
    "processes": [],
    "files": [],
    "registry": [],
    "ips": [],
    "domains": [],
    "users": []
  }},
  "recommended_actions": []
}}

INCIDENT
{incident_json}"""

    def _validate_incident_input(self, incident: dict[str, Any]) -> None:
        """Reject malformed incident input before consuming API quota."""
        if not isinstance(incident, dict):
            raise ValueError("incident must be a dictionary")
        if not incident:
            raise ValueError("incident must not be empty")

        timeline = incident.get("timeline")
        if timeline is not None and not isinstance(timeline, list):
            raise ValueError("incident.timeline must be a list when present")

        process_tree = incident.get("process_tree")
        if process_tree is not None and not isinstance(process_tree, list):
            raise ValueError("incident.process_tree must be a list when present")

        attack_chain = incident.get("attack_chain")
        if attack_chain is not None and not isinstance(attack_chain, list):
            raise ValueError("incident.attack_chain must be a list when present")

    def _parse_and_validate_response(self, response_text: str | None) -> GeminiAnalysis:
        """Parse Gemini response text and validate its schema."""
        if response_text is None or not response_text.strip():
            raise ValueError("Gemini returned an empty response")

        try:
            parsed = json.loads(response_text)
        except json.JSONDecodeError as error:
            raise ValueError("Gemini returned invalid JSON") from error

        return self._validate_analysis(parsed)

    def _validate_analysis(self, value: Any) -> GeminiAnalysis:
        """Validate the complete Gemini analysis schema."""
        if not isinstance(value, dict):
            raise ValueError("Gemini JSON response must be an object")

        self._validate_exact_keys(value, self.TOP_LEVEL_KEYS, "Gemini JSON response")
        self._validate_enum_string(
            value["activity_classification"],
            self.CLASSIFICATIONS,
            "activity_classification",
        )
        self._validate_attack_summary(value["attack_summary"])
        self._validate_attack_chain(value["attack_chain"])
        self._validate_string_list(value["mitre_tactics"], "mitre_tactics")
        self._validate_enum_string(value["risk_level"], self.RISK_LEVELS, "risk_level")
        self._validate_confidence(value["confidence"])
        self._validate_string_list(value["affected_assets"], "affected_assets")
        self._validate_ioc(value["ioc"])
        self._validate_string_list(value["recommended_actions"], "recommended_actions")

        return cast(GeminiAnalysis, value)

    def _validate_attack_summary(self, value: Any) -> None:
        if not isinstance(value, dict):
            raise ValueError("attack_summary must be an object")
        self._validate_exact_keys(value, self.ATTACK_SUMMARY_KEYS, "attack_summary")
        self._validate_nonempty_string(value["title"], "attack_summary.title")
        self._validate_nonempty_string(value["description"], "attack_summary.description")

    def _validate_attack_chain(self, value: Any) -> None:
        if not isinstance(value, list):
            raise ValueError("attack_chain must be a list")

        for index, item in enumerate(value):
            field_name = f"attack_chain[{index}]"
            if not isinstance(item, dict):
                raise ValueError(f"{field_name} must be an object")

            self._validate_exact_keys(item, self.ATTACK_CHAIN_KEYS, field_name)
            for key in self.ATTACK_CHAIN_KEYS:
                self._validate_nullable_string(item[key], f"{field_name}.{key}")

    def _validate_ioc(self, value: Any) -> None:
        if not isinstance(value, dict):
            raise ValueError("ioc must be an object")
        self._validate_exact_keys(value, self.IOC_KEYS, "ioc")
        for key in sorted(self.IOC_KEYS):
            self._validate_string_list(value[key], f"ioc.{key}")

    def _validate_consistency(self, analysis: GeminiAnalysis) -> None:
        """Reject internally contradictory Gemini conclusions."""
        classification = analysis["activity_classification"]
        risk = analysis["risk_level"]
        chain = analysis["attack_chain"]
        tactics = analysis["mitre_tactics"]

        if bool(chain) != bool(tactics):
            raise ValueError(
                "Gemini response is inconsistent: attack_chain and "
                "mitre_tactics must both be empty or both be populated"
            )

        if classification == "Normal Activity":
            if chain or tactics:
                raise ValueError(
                    "Normal Activity must not contain an attack chain or MITRE tactics"
                )
            if risk != "Low":
                raise ValueError("Normal Activity must have Low risk")

        if classification == "Administrative Activity" and risk in {"High", "Critical"}:
            raise ValueError(
                "Administrative Activity cannot have High or Critical risk"
            )

        if classification == "Malicious Activity" and analysis["confidence"] < 40:
            raise ValueError(
                "Malicious Activity requires analysis confidence of at least 40"
            )

    def _validate_confidence(self, value: Any) -> None:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("confidence must be an integer")
        if not 0 <= value <= 100:
            raise ValueError("confidence must be between 0 and 100")

    def _validate_enum_string(
        self,
        value: Any,
        allowed: set[str],
        field_name: str,
    ) -> None:
        if not isinstance(value, str) or value not in allowed:
            raise ValueError(
                f"{field_name} must be one of {sorted(allowed)}"
            )

    def _validate_nonempty_string(self, value: Any, field_name: str) -> None:
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{field_name} must be a non-empty string")

    def _validate_nullable_string(self, value: Any, field_name: str) -> None:
        if value is not None and not isinstance(value, str):
            raise ValueError(f"{field_name} must be a string or null")

    def _validate_string_list(self, value: Any, field_name: str) -> None:
        if not isinstance(value, list):
            raise ValueError(f"{field_name} must be a list")
        for index, item in enumerate(value):
            if not isinstance(item, str):
                raise ValueError(f"{field_name}[{index}] must be a string")

    def _validate_exact_keys(
        self,
        value: dict[Any, Any],
        expected_keys: set[str],
        object_name: str,
    ) -> None:
        actual_keys = set(value)
        if actual_keys == expected_keys:
            return

        missing_keys = sorted(expected_keys - actual_keys)
        extra_keys = sorted(actual_keys - expected_keys)
        raise ValueError(
            f"{object_name} has invalid keys: "
            f"missing={missing_keys}, extra={extra_keys}"
        )