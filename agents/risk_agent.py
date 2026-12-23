"""Calculate deterministic incident risk from Wazuh, MITRE and IOC evidence."""

from __future__ import annotations

from copy import deepcopy
from typing import Any, TypedDict


class RiskFactor(TypedDict):
    name: str
    raw_score: float
    weight: float
    score: float
    reason: str


class RiskResult(TypedDict):
    score: float
    level: str
    factors: list[RiskFactor]
    wazuh_rule_score: float
    technique_score: float
    tactic_score: float
    ioc_score: float
    ai_risk_level: str | None
    activity_classification: str | None


class RiskAgent:
    """Calculate deterministic risk using four fixed security criteria."""

    RULE_WEIGHT = 0.30
    TECHNIQUE_WEIGHT = 0.30
    TACTIC_WEIGHT = 0.20
    IOC_WEIGHT = 0.20

    TACTIC_LEVEL_SCORE = {
        "reconnaissance": 25,
        "resource development": 25,
        "discovery": 25,

        "initial access": 50,
        "execution": 50,

        "persistence": 75,
        "privilege escalation": 75,
        "defense evasion": 75,
        "credential access": 75,
        "lateral movement": 75,

        "collection": 100,
        "command and control": 100,
        "exfiltration": 100,
        "impact": 100,
    }

    IOC_LEVEL_SCORE = {
        "processes": 25,
        "process": 25,
        "users": 25,
        "usernames": 25,
        "username": 25,
        "hostnames": 25,
        "hostname": 25,

        "command_lines": 50,
        "commandline": 50,
        "commands": 50,
        "registry": 50,
        "registry_keys": 50,
        "files": 50,
        "file_paths": 50,
        "filepath": 50,

        "ips": 75,
        "ip": 75,
        "domains": 75,
        "domain": 75,
        "urls": 75,
        "url": 75,

        "file_hashes": 100,
        "hashes": 100,
        "filehash": 100,
        "yara": 100,
        "yara_rules": 100,
        "malware_signatures": 100,
        "malware_signature": 100,
    }

    def calculate_risk(
        self,
        incident: dict[str, Any],
        analysis: dict[str, Any],
    ) -> RiskResult:

        factors: list[RiskFactor] = []

        rule_raw, max_rule_level = self._rule_level_score(
            incident
        )

        rule_score = round(
            rule_raw * self.RULE_WEIGHT,
            2,
        )

        factors.append(
            {
                "name": "wazuh_rule_level",
                "raw_score": rule_raw,
                "weight": self.RULE_WEIGHT,
                "score": rule_score,
                "reason": (
                    f"Highest Wazuh Rule Level is {max_rule_level}; "
                    f"table score = {rule_raw}/100."
                ),
            }
        )

        technique_raw, highest_technique_tactic = (
            self._technique_score(
                incident,
                analysis,
            )
        )

        technique_score = round(
            technique_raw
            * self.TECHNIQUE_WEIGHT,
            2,
        )

        factors.append(
            {
                "name": "mitre_technique",
                "raw_score": technique_raw,
                "weight": self.TECHNIQUE_WEIGHT,
                "score": technique_score,
                "reason": (
                    "Highest technique risk is derived from MITRE "
                    f"tactic '{highest_technique_tactic or 'Unknown'}'; "
                    f"table score = {technique_raw}/100."
                ),
            }
        )

        tactic_raw, tactic_count, highest_tactic = (
            self._attack_chain_tactic_score(
                incident,
                analysis,
            )
        )

        tactic_score = round(
            tactic_raw
            * self.TACTIC_WEIGHT,
            2,
        )

        factors.append(
            {
                "name": "mitre_tactic_chain",
                "raw_score": tactic_raw,
                "weight": self.TACTIC_WEIGHT,
                "score": tactic_score,
                "reason": (
                    f"Incident contains {tactic_count} distinct MITRE "
                    f"tactic(s); highest tactic is "
                    f"'{highest_tactic or 'Unknown'}'."
                ),
            }
        )

        ioc_raw, highest_ioc_type, ioc_count = (
            self._ioc_score(
                incident,
                analysis,
            )
        )

        ioc_score = round(
            ioc_raw
            * self.IOC_WEIGHT,
            2,
        )

        factors.append(
            {
                "name": "indicators_of_compromise",
                "raw_score": ioc_raw,
                "weight": self.IOC_WEIGHT,
                "score": ioc_score,
                "reason": (
                    f"Detected {ioc_count} IOC value(s); strongest "
                    f"IOC category is "
                    f"'{highest_ioc_type or 'None'}'."
                ),
            }
        )

        score = round(
            rule_score
            + technique_score
            + tactic_score
            + ioc_score,
            2,
        )

        score = min(
            max(score, 0.0),
            100.0,
        )

        return {
            "score": score,
            "level": self._level(score),
            "factors": deepcopy(factors),
            "wazuh_rule_score": rule_score,
            "technique_score": technique_score,
            "tactic_score": tactic_score,
            "ioc_score": ioc_score,
            "ai_risk_level": self._clean_string(
                analysis.get("risk_level")
            ),
            "activity_classification": self._clean_string(
                analysis.get(
                    "activity_classification"
                )
            ),
        }

    def assess(
        self,
        incident: dict[str, Any],
        analysis: dict[str, Any],
    ) -> RiskResult:

        return self.calculate_risk(
            incident,
            analysis,
        )

    def _rule_level_score(
        self,
        incident: dict[str, Any],
    ) -> tuple[int, int]:

        levels: list[int] = []

        for key in (
            "rule_level",
            "max_rule_level",
            "wazuh_rule_level",
        ):
            value = self._safe_int(
                incident.get(key)
            )

            if value >= 0:
                levels.append(value)

        events = incident.get(
            "events"
        )

        if isinstance(events, list):

            for event in events:

                if not isinstance(
                    event,
                    dict,
                ):
                    continue

                for key in (
                    "rule_level",
                    "wazuh_rule_level",
                ):
                    value = self._safe_int(
                        event.get(key)
                    )

                    if value >= 0:
                        levels.append(value)

        max_level = max(
            levels,
            default=0,
        )

        if max_level <= 0:
            return 0, max_level

        if max_level <= 3:
            return 20, max_level

        if max_level <= 6:
            return 40, max_level

        if max_level <= 9:
            return 60, max_level

        if max_level <= 12:
            return 80, max_level

        return 100, max_level

    def _technique_score(
        self,
        incident: dict[str, Any],
        analysis: dict[str, Any],
    ) -> tuple[int, str | None]:

        tactics = self._collect_tactics_from_techniques(
            incident,
            analysis,
        )

        if not tactics:
            tactics = self._collect_tactics(
                incident,
                analysis,
            )

        best_score = 0
        best_tactic = None

        for tactic in tactics:

            score = self._tactic_level_score(
                tactic
            )

            if score > best_score:
                best_score = score
                best_tactic = tactic

        return (
            best_score,
            best_tactic,
        )

    def _attack_chain_tactic_score(
        self,
        incident: dict[str, Any],
        analysis: dict[str, Any],
    ) -> tuple[int, int, str | None]:

        tactics = self._collect_tactics(
            incident,
            analysis,
        )

        tactic_count = len(
            tactics
        )

        if tactic_count == 0:
            return 0, 0, None

        highest_tactic_score = 0
        highest_tactic = None

        for tactic in tactics:

            score = self._tactic_level_score(
                tactic
            )

            if score > highest_tactic_score:
                highest_tactic_score = score
                highest_tactic = tactic

        if (
            tactic_count >= 7
            and highest_tactic_score >= 100
        ):
            chain_score = 100

        elif (
            tactic_count >= 5
            and highest_tactic_score >= 75
        ):
            chain_score = 75

        elif (
            tactic_count >= 3
            and highest_tactic_score >= 50
        ):
            chain_score = 50

        else:
            chain_score = 25

        return (
            chain_score,
            tactic_count,
            highest_tactic,
        )

    def _ioc_score(
        self,
        incident: dict[str, Any],
        analysis: dict[str, Any],
    ) -> tuple[int, str | None, int]:

        ioc_sources = []

        analysis_ioc = analysis.get(
            "ioc"
        )

        incident_ioc = incident.get(
            "ioc"
        )

        if isinstance(
            analysis_ioc,
            dict,
        ):
            ioc_sources.append(
                analysis_ioc
            )

        if isinstance(
            incident_ioc,
            dict,
        ):
            ioc_sources.append(
                incident_ioc
            )

        best_score = 0
        best_type = None
        total_count = 0

        for ioc in ioc_sources:
            for key, value in ioc.items():
                normalized_key = (
                    str(key)
                    .strip()
                    .lower()
                    .replace(" ", "_")
                    .replace("-", "_")
                )
                values = (
                    value
                    if isinstance(
                        value,
                        list,
                    )
                    else [value]
                    if value not in (
                        None,
                        "",
                    )
                    else []
                )
                valid_values = [
                    item
                    for item in values
                    if item not in (
                        None,
                        "",
                    )
                ]
                if not valid_values:
                    continue

                total_count += len(
                    valid_values
                )
                score = (
                    self.IOC_LEVEL_SCORE.get(
                        normalized_key,
                        0,
                    )
                )
                if score > best_score:

                    best_score = score
                    best_type = normalized_key

        return (
            best_score,
            best_type,
            total_count,
        )

    def _collect_tactics_from_techniques(
        self,
        incident: dict[str, Any],
        analysis: dict[str, Any],
    ) -> list[str]:

        tactics: list[str] = []

        mappings = incident.get(
            "technique_mapping"
        )

        if isinstance(
            mappings,
            list,
        ):

            for mapping in mappings:

                if not isinstance(
                    mapping,
                    dict,
                ):
                    continue

                tactics.extend(
                    self._string_list(
                        mapping.get(
                            "tactics"
                        )
                    )
                )

        events = incident.get(
            "events"
        )

        if isinstance(
            events,
            list,
        ):

            for event in events:

                if not isinstance(
                    event,
                    dict,
                ):
                    continue

                mappings = event.get(
                    "technique_mapping"
                )

                if not isinstance(
                    mappings,
                    list,
                ):
                    continue

                for mapping in mappings:

                    if not isinstance(
                        mapping,
                        dict,
                    ):
                        continue

                    tactics.extend(
                        self._string_list(
                            mapping.get(
                                "tactics"
                            )
                        )
                    )

        if not tactics:

            tactics.extend(
                self._string_list(
                    analysis.get(
                        "mitre_tactics"
                    )
                )
            )

        return self._unique_case_insensitive(
            tactics
        )

    def _collect_tactics(
        self,
        incident: dict[str, Any],
        analysis: dict[str, Any],
    ) -> list[str]:

        tactics: list[str] = []

        tactics.extend(
            self._string_list(
                incident.get(
                    "mitre_tactics"
                )
            )
        )

        tactics.extend(
            self._string_list(
                analysis.get(
                    "mitre_tactics"
                )
            )
        )

        attack_chain = analysis.get(
            "attack_chain"
        )

        if isinstance(
            attack_chain,
            list,
        ):

            for step in attack_chain:

                if not isinstance(
                    step,
                    dict,
                ):
                    continue

                tactics.extend(
                    self._string_list(
                        step.get(
                            "tactics"
                        )
                    )
                )

                tactic = self._clean_string(
                    step.get(
                        "tactic"
                    )
                )

                if tactic:
                    tactics.append(
                        tactic
                    )

        events = incident.get(
            "events"
        )

        if isinstance(
            events,
            list,
        ):

            for event in events:

                if not isinstance(
                    event,
                    dict,
                ):
                    continue

                tactics.extend(
                    self._string_list(
                        event.get(
                            "mitre_tactics"
                        )
                    )
                )

        return self._unique_case_insensitive(
            tactics
        )

    def _tactic_level_score(
        self,
        tactic: Any,
    ) -> int:

        text = self._normalize_tactic(
            tactic
        )

        return self.TACTIC_LEVEL_SCORE.get(
            text,
            0,
        )

    def _normalize_tactic(
        self,
        value: Any,
    ) -> str:

        text = (
            self._clean_string(
                value
            )
            or ""
        )

        text = text.replace(
            "_",
            " ",
        )

        text = text.replace(
            "-",
            " ",
        )

        text = " ".join(
            text.split()
        )

        return text.lower()

    def _level(
        self,
        score: float,
    ) -> str:

        if score >= 75:
            return "Critical"

        if score >= 50:
            return "High"

        if score >= 25:
            return "Medium"

        return "Low"

    def _string_list(
        self,
        value: Any,
    ) -> list[str]:

        if value is None:
            return []

        if isinstance(
            value,
            str,
        ):
            return [
                value
            ]

        if not isinstance(
            value,
            (
                list,
                tuple,
                set,
            ),
        ):
            return []

        result = []

        for item in value:

            text = self._clean_string(
                item
            )

            if text:
                result.append(
                    text
                )

        return result

    def _unique_case_insensitive(
        self,
        values: list[str],
    ) -> list[str]:

        result = []
        seen = set()

        for value in values:

            text = self._clean_string(
                value
            )

            if not text:
                continue

            normalized = (
                text.lower()
                .replace("_", " ")
                .replace("-", " ")
            )

            normalized = " ".join(
                normalized.split()
            )

            if normalized in seen:
                continue

            seen.add(
                normalized
            )

            result.append(
                text
            )

        return result

    def _clean_string(
        self,
        value: Any,
    ) -> str | None:

        if not isinstance(
            value,
            str,
        ):
            return None

        text = value.strip()

        return (
            text
            if text
            else None
        )

    def _safe_int(
        self,
        value: Any,
    ) -> int:

        if isinstance(
            value,
            bool,
        ):
            return -1

        if isinstance(
            value,
            int,
        ):
            return value

        if isinstance(
            value,
            float,
        ):
            return int(
                value
            )

        if isinstance(
            value,
            str,
        ):

            try:
                return int(
                    value.strip()
                )

            except ValueError:
                return -1

        return -1