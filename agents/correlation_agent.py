from __future__ import annotations

import argparse
import json

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


class CorrelationAgent:
    def __init__(
        self,
        time_window_minutes: int = 10,
        maximum_incident_duration_minutes: int = 20,
        minimum_score: int = 55,
        max_events_per_incident: int = 30,
    ) -> None:
        self.time_window = timedelta(minutes=time_window_minutes)
        self.maximum_incident_duration = timedelta(
            minutes=maximum_incident_duration_minutes
        )
        self.minimum_score = minimum_score
        self.max_events_per_incident = max_events_per_incident

    def correlate(
        self,
        events: list[dict[str, Any]],
        show_comparison: bool = False,
    ) -> list[dict[str, Any]]:
        ordered_events = sorted(
            events,
            key=self._event_sort_key,
        )

        incidents: list[_IncidentBuilder] = []

        for event in ordered_events:
            best_incident = None
            best_score = 0

            for incident in incidents:
                score = incident.correlation_score(
                    event=event,
                    time_window=self.time_window,
                    maximum_incident_duration=self.maximum_incident_duration,
                    max_events_per_incident=self.max_events_per_incident,
                )

                if score > best_score:
                    best_score = score
                    best_incident = incident

            if (
                best_incident is not None
                and best_score >= self.minimum_score
            ):
                best_incident.add_event(
                    event,
                    best_score,
                )
            else:
                incidents.append(
                    _IncidentBuilder(event)
                )

        result = [
            incident.to_dict(
                f"INC-{index:04d}"
            )
            for index, incident in enumerate(
                incidents,
                start=1,
            )
        ]

        if show_comparison:
            self._print_comparison(
                events_before=ordered_events,
                incidents_after=result,
            )

        return result

    @staticmethod
    def _print_comparison(
        events_before: list[dict[str, Any]],
        incidents_after: list[dict[str, Any]],
    ) -> None:

        """In máº«u dá»¯ liá»‡u trÆ°á»›c vÃ  sau khi tÆ°Æ¡ng quan."""

        event_fields = (
            "timestamp",
            "rule_id",
            "rule_level",
            "hostname",
            "username",
            "process_name",
            "source_ip",
            "mitre_techniques",
            "mitre_tactics",
            "mapping_method",
            "mapping_confidence",
        )

        event_samples = [
            {
                field: event.get(field)
                for field in event_fields
                if event.get(field) not in (
                    None,
                    "",
                    [],
                )
            }
            for event in events_before[:5]
        ]

        incident_fields = (
            "incident_id",
            "start_time",
            "end_time",
            "duration_seconds",
            "hostname",
            "username",
            "processes",
            "mitre_techniques",
            "mitre_tactics",
            "event_count",
            "correlation_confidence",
            "correlation_average_score",
            "severity",
            "attack_chain",
        )

        incident_samples = [
            {
                field: incident.get(field)
                for field in incident_fields
                if incident.get(field) not in (
                    None,
                    "",
                    [],
                )
            }
            for incident in incidents_after[:3]
        ]

        print("\n" + "=" * 78)
        print("Dá»® LIá»†U TRÆ¯á»šC VÃ€ SAU KHI QUA CORRELATION AGENT")
        print("=" * 78)

        print("\n[1] TRÆ¯á»šC KHI TÆ¯Æ NG QUAN")
        print("Dáº¡ng dá»¯ liá»‡u: cÃ¡c log riÃªng láº» Ä‘Ã£ Ã¡nh xáº¡ MITRE")
        print(f"Tá»•ng sá»‘ log Ä‘áº§u vÃ o: {len(events_before)}")
        print("Hiá»ƒn thá»‹ tá»‘i Ä‘a 5 log máº«u:")
        print("-" * 78)
        print(
            json.dumps(
                event_samples,
                indent=4,
                ensure_ascii=False,
                default=str,
            )
        )

        print("\n[2] CORRELATION AGENT ÄÃƒ THá»°C HIá»†N")
        print("- Sáº¯p xáº¿p log theo thá»i gian.")
        print("- So sÃ¡nh MITRE, mÃ¡y, tiáº¿n trÃ¬nh, ngÆ°á»i dÃ¹ng, IP vÃ  hÃ nh vi.")
        print("- GhÃ©p log cÃ³ Ä‘iá»ƒm tÆ°Æ¡ng quan tá»« 55 trá»Ÿ lÃªn.")
        print("- Táº¡o Incident má»›i khi khÃ´ng tÃ¬m Ä‘Æ°á»£c nhÃ³m phÃ¹ há»£p.")

        print("\n[3] SAU KHI TÆ¯Æ NG QUAN")
        print("Dáº¡ng dá»¯ liá»‡u: cÃ¡c Incident chá»©a nhiá»u log liÃªn quan")
        print(f"Tá»•ng sá»‘ Incident: {len(incidents_after)}")
        print("Hiá»ƒn thá»‹ tá»‘i Ä‘a 3 Incident máº«u:")
        print("-" * 78)
        print(
            json.dumps(
                incident_samples,
                indent=4,
                ensure_ascii=False,
                default=str,
            )
        )

        print("=" * 78)

    @staticmethod
    def _event_sort_key(
        event: dict[str, Any],
    ):
        timestamp = _parse_timestamp(
            event.get("timestamp")
        )

        return (
            timestamp is None,
            timestamp
            or datetime.max.replace(
                tzinfo=timezone.utc
            ),
        )


class _IncidentBuilder:
    def __init__(
        self,
        first_event: dict[str, Any],
    ) -> None:
        self.events: list[dict[str, Any]] = []
        self.scores: list[int] = []

        self.start_time: datetime | None = None
        self.end_time: datetime | None = None
        self.max_rule_level: int | None = None

        self.add_event(
            first_event,
            100,
        )

    def add_event(
        self,
        event: dict[str, Any],
        score: int,
    ) -> None:
        self.events.append(event)
        self.scores.append(score)

        timestamp = _parse_timestamp(
            event.get("timestamp")
        )

        if timestamp is not None:
            if self.start_time is None:
                self.start_time = timestamp
            else:
                self.start_time = min(
                    self.start_time,
                    timestamp,
                )

            if self.end_time is None:
                self.end_time = timestamp
            else:
                self.end_time = max(
                    self.end_time,
                    timestamp,
                )

        level = event.get("rule_level")

        if isinstance(level, int):
            if self.max_rule_level is None:
                self.max_rule_level = level
            else:
                self.max_rule_level = max(
                    self.max_rule_level,
                    level,
                )

    def correlation_score(
        self,
        event: dict[str, Any],
        time_window: timedelta,
        maximum_incident_duration: timedelta,
        max_events_per_incident: int,
    ) -> int:
        if len(self.events) >= max_events_per_incident:
            return 0

        event_time = _parse_timestamp(
            event.get("timestamp")
        )

        if (
            event_time is None
            or self.start_time is None
            or self.end_time is None
        ):
            return 0

        total_duration = (
            event_time
            - self.start_time
        )

        if total_duration > maximum_incident_duration:
            return 0

        distance_from_last = (
            event_time
            - self.end_time
        )

        if distance_from_last < timedelta(0):
            return 0

        if distance_from_last > time_window:
            return 0

        best_score = 0

        recent_events = self.events[-20:]

        for old_event in recent_events:
            score = self._pair_score(
                old_event,
                event,
                time_window,
            )

            if score > best_score:
                best_score = score

        return best_score

    def _pair_score(
        self,
        old: dict[str, Any],
        new: dict[str, Any],
        time_window: timedelta,
    ) -> int:
        old_time = _parse_timestamp(
            old.get("timestamp")
        )

        new_time = _parse_timestamp(
            new.get("timestamp")
        )

        if (
            old_time is None
            or new_time is None
        ):
            return 0

        distance = (
            new_time
            - old_time
        )

        if distance < timedelta(0):
            return 0

        if distance > time_window:
            return 0

        old_host = old.get("hostname")
        new_host = new.get("hostname")

        if (
            old_host
            and new_host
            and old_host != new_host
        ):
            return 0

        strong_score = self._strong_pair_score(
            old,
            new,
        )

        if strong_score == 0:
            return 0

        score = strong_score

        if (
            old_host
            and new_host
            and old_host == new_host
        ):
            score += 5

        old_user = old.get("username")
        new_user = new.get("username")

        if (
            old_user
            and new_user
            and old_user == new_user
            and not old.get("is_generic_user")
            and not new.get("is_generic_user")
        ):
            score += 8

        old_process = old.get(
            "process_name"
        )

        new_process = new.get(
            "process_name"
        )

        if (
            old_process
            and new_process
            and old_process == new_process
        ):
            score += 8

        old_source_ip = old.get(
            "source_ip"
        )

        new_source_ip = new.get(
            "source_ip"
        )

        if (
            old_source_ip
            and new_source_ip
            and old_source_ip == new_source_ip
        ):
            score += 5

        old_techniques = set(
            old.get("mitre_techniques")
            or []
        )

        new_techniques = set(
            new.get("mitre_techniques")
            or []
        )

        if (
            old_techniques
            and new_techniques
            and old_techniques & new_techniques
        ):
            score += 10

        seconds = distance.total_seconds()

        if seconds <= 5:
            score += 12
        elif seconds <= 15:
            score += 10
        elif seconds <= 30:
            score += 8
        elif seconds <= 60:
            score += 6
        elif seconds <= 180:
            score += 4
        elif seconds <= 300:
            score += 2

        return score

    def _strong_pair_score(
        self,
        old: dict[str, Any],
        new: dict[str, Any],
    ) -> int:
        scores: list[int] = []

        old_guid = old.get(
            "process_guid"
        )

        new_guid = new.get(
            "process_guid"
        )

        old_parent_guid = old.get(
            "parent_process_guid"
        )

        new_parent_guid = new.get(
            "parent_process_guid"
        )

        if (
            old_guid
            and new_guid
            and old_guid == new_guid
        ):
            scores.append(100)

        if (
            old_guid
            and new_parent_guid
            and old_guid == new_parent_guid
        ):
            scores.append(95)

        if (
            new_guid
            and old_parent_guid
            and new_guid == old_parent_guid
        ):
            scores.append(95)

        old_process = old.get(
            "process_name"
        )

        new_process = new.get(
            "process_name"
        )

        old_parent_process = old.get(
            "parent_process_name"
        )

        new_parent_process = new.get(
            "parent_process_name"
        )

        old_user = old.get(
            "username"
        )

        new_user = new.get(
            "username"
        )

        same_process = (
            old_process
            and new_process
            and old_process == new_process
        )

        same_user = (
            old_user
            and new_user
            and old_user == new_user
            and not old.get(
                "is_generic_user"
            )
            and not new.get(
                "is_generic_user"
            )
        )

        old_command = old.get(
            "command_signature"
        )

        new_command = new.get(
            "command_signature"
        )

        if (
            same_process
            and old_command
            and new_command
            and old_command == new_command
        ):
            scores.append(75)

        if (
            same_process
            and same_user
        ):
            scores.append(55)

        old_techniques = set(
            old.get("mitre_techniques")
            or []
        )

        new_techniques = set(
            new.get("mitre_techniques")
            or []
        )

        technique_overlap = bool(
            old_techniques
            and new_techniques
            and old_techniques
            & new_techniques
        )

        if (
            same_process
            and technique_overlap
        ):
            scores.append(60)

        if (
            same_user
            and technique_overlap
        ):
            scores.append(55)

        if (
            old_process
            and new_parent_process
            and old_process
            == new_parent_process
        ):
            scores.append(65)

        if (
            new_process
            and old_parent_process
            and new_process
            == old_parent_process
        ):
            scores.append(65)

        if (
            old_parent_process
            and new_parent_process
            and old_parent_process
            == new_parent_process
            and same_user
        ):
            scores.append(55)

        old_target_object = old.get(
            "target_object"
        )

        new_target_object = new.get(
            "target_object"
        )

        if (
            old_target_object
            and new_target_object
            and old_target_object
            == new_target_object
        ):
            if same_process:
                scores.append(80)
            elif same_user:
                scores.append(65)

        old_target_file = old.get(
            "target_filename"
        )

        new_target_file = new.get(
            "target_filename"
        )

        if (
            old_target_file
            and new_target_file
            and old_target_file
            == new_target_file
        ):
            if same_process:
                scores.append(80)
            elif same_user:
                scores.append(65)

        old_source_ip = old.get(
            "source_ip"
        )

        new_source_ip = new.get(
            "source_ip"
        )

        old_target_user = (
            old.get("target_username")
            or old.get("username")
        )

        new_target_user = (
            new.get("target_username")
            or new.get("username")
        )

        if (
            old_source_ip
            and new_source_ip
            and old_source_ip
            == new_source_ip
            and self._credential_event(old)
            and self._credential_event(new)
        ):
            if (
                old_target_user
                and new_target_user
                and old_target_user
                == new_target_user
            ):
                scores.append(75)
            else:
                scores.append(60)

        if (
            self._credential_event(old)
            and self._credential_event(new)
            and technique_overlap
        ):
            scores.append(60)

        if self._same_behavior_family(
            old,
            new,
        ):
            scores.append(55)

        return max(
            scores,
            default=0,
        )

    def _same_behavior_family(
        self,
        old: dict[str, Any],
        new: dict[str, Any],
    ) -> bool:
        old_family = self._behavior_family(
            old
        )

        new_family = self._behavior_family(
            new
        )

        if (
            old_family is None
            or new_family is None
        ):
            return False

        if old_family != new_family:
            return False

        old_user = old.get(
            "username"
        )

        new_user = new.get(
            "username"
        )

        same_user = (
            old_user
            and new_user
            and old_user == new_user
        )

        old_process = old.get(
            "process_name"
        )

        new_process = new.get(
            "process_name"
        )

        same_process = (
            old_process
            and new_process
            and old_process == new_process
        )

        return bool(
            same_user
            or same_process
        )

    @staticmethod
    def _behavior_family(
        event: dict[str, Any],
    ) -> str | None:
        process = str(
            event.get(
                "process_name"
            )
            or ""
        ).lower()

        command = str(
            event.get(
                "command_line"
            )
            or ""
        ).lower()

        description = str(
            event.get(
                "description"
            )
            or ""
        ).lower()

        text = " ".join(
            (
                process,
                command,
                description,
            )
        )

        if (
            "powershell" in text
            or process == "pwsh.exe"
        ):
            return "powershell"

        if (
            "schtasks" in text
            or "scheduled task" in text
        ):
            return "scheduled_task"

        if any(
            indicator in text
            for indicator in (
                "get-childitem",
                "dir ",
                "directory discovery",
                "file and directory",
                "tree.exe",
                "tree.com",
            )
        ):
            return "file_discovery"

        if any(
            indicator in text
            for indicator in (
                "password spray",
                "passwordspray",
                "domainpasswordspray",
            )
        ):
            return "password_spray"

        if any(
            indicator in text
            for indicator in (
                "password guessing",
                "brute force",
                "failed logon",
                "logon failure",
                "authentication failure",
            )
        ):
            return "credential_attack"

        if (
            "whoami" in text
        ):
            return "user_discovery"

        if (
            event.get(
                "target_object"
            )
        ):
            return "registry"

        return None

    @staticmethod
    def _credential_event(
        event: dict[str, Any],
    ) -> bool:
        techniques = set(
            event.get(
                "mitre_techniques"
            )
            or []
        )

        if any(
            str(technique).startswith(
                "T1110"
            )
            for technique in techniques
        ):
            return True

        text = " ".join(
            str(
                event.get(field)
                or ""
            )
            for field in (
                "description",
                "command_line",
                "details",
            )
        ).lower()

        indicators = (
            "password",
            "credential",
            "logon failure",
            "failed logon",
            "brute force",
            "password spray",
            "authentication failure",
        )

        return any(
            indicator in text
            for indicator in indicators
        )

    def to_dict(
        self,
        incident_id: str,
    ) -> dict[str, Any]:
        ordered = sorted(
            self.events,
            key=lambda event: (
                _parse_timestamp(
                    event.get(
                        "timestamp"
                    )
                )
                or datetime.max.replace(
                    tzinfo=timezone.utc
                )
            ),
        )

        hostnames = _collect(
            ordered,
            "hostname",
        )

        usernames = _collect(
            ordered,
            "username",
        )

        processes = _collect(
            ordered,
            "process_name",
        )

        source_ips = _collect(
            ordered,
            "source_ip",
        )

        destination_ips = _collect(
            ordered,
            "destination_ip",
        )

        mitre_techniques = (
            _collect_lists(
                ordered,
                "mitre_techniques",
            )
        )

        mitre_tactics = (
            _collect_lists(
                ordered,
                "mitre_tactics",
            )
        )

        return {
            "incident_id":
                incident_id,

            "start_time":
                _format_time(
                    self.start_time
                ),

            "end_time":
                _format_time(
                    self.end_time
                ),

            "duration_seconds":
                self._duration_seconds(),

            "hostname":
                _single_or_list(
                    hostnames
                ),

            "username":
                _single_or_list(
                    usernames
                ),

            "source_ips":
                sorted(
                    source_ips
                ),

            "destination_ips":
                sorted(
                    destination_ips
                ),

            "processes":
                sorted(
                    processes
                ),

            "mitre_techniques":
                sorted(
                    mitre_techniques
                ),

            "mitre_tactics":
                sorted(
                    mitre_tactics
                ),

            "event_count":
                len(
                    ordered
                ),

            "correlation_confidence":
                self._confidence(),

            "correlation_average_score":
                self._average_score(),

            "severity":
                self._severity(),

            "timeline": [
                self._timeline_entry(
                    event
                )
                for event in ordered
            ],

            "process_tree":
                self._build_process_tree(
                    ordered
                ),

            "attack_chain":
                self._build_attack_chain(
                    ordered
                ),
        }

    @staticmethod
    def _timeline_entry(
        event: dict[str, Any],
    ) -> dict[str, Any]:
        fields = (
            "timestamp",
            "rule_id",
            "rule_level",
            "description",
            "event_source",
            "username",
            "target_username",
            "process_name",
            "process_id",
            "process_guid",
            "command_line",
            "command_signature",
            "parent_process_name",
            "parent_process_id",
            "parent_process_guid",
            "parent_command_line",
            "integrity_level",
            "current_directory",
            "target_filename",
            "target_object",
            "source_ip",
            "destination_ip",
            "logon_id",
            "session_id",
            "mitre_techniques",
            "mitre_tactics",
            "mapping_method",
            "mapping_confidence",
            "mapping_evidence",
        )

        return {
            field: event.get(field)
            for field in fields
        }

    @staticmethod
    def _build_process_tree(
        events: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        process_events = [
            event
            for event in events
            if (
                event.get(
                    "process_guid"
                )
                or event.get(
                    "process_name"
                )
                or event.get(
                    "process_id"
                )
            )
        ]

        nodes = {}
        children = {}

        for index, event in enumerate(
            process_events
        ):
            guid = (
                event.get(
                    "process_guid"
                )
                or f"event-{index}"
            )

            parent_guid = event.get(
                "parent_process_guid"
            )

            nodes[guid] = {
                "process_guid":
                    event.get(
                        "process_guid"
                    ),

                "process_name":
                    event.get(
                        "process_name"
                    ),

                "process_id":
                    event.get(
                        "process_id"
                    ),

                "command_line":
                    event.get(
                        "command_line"
                    ),

                "parent_process_guid":
                    parent_guid,

                "timestamp":
                    event.get(
                        "timestamp"
                    ),

                "children": [],
            }

            if parent_guid:
                children.setdefault(
                    parent_guid,
                    [],
                ).append(
                    guid
                )

        for (
            parent_guid,
            child_ids
        ) in children.items():
            if parent_guid not in nodes:
                continue

            nodes[
                parent_guid
            ]["children"] = [
                nodes[child]
                for child in child_ids
                if child in nodes
            ]

        roots = []

        for _, node in nodes.items():
            parent_guid = node.get(
                "parent_process_guid"
            )

            if (
                not parent_guid
                or parent_guid
                not in nodes
            ):
                roots.append(
                    node
                )

        return roots

    @staticmethod
    def _build_attack_chain(
        events: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        chain = []
        seen = set()

        for event in events:
            techniques = (
                event.get(
                    "mitre_techniques"
                )
                or []
            )

            tactics = (
                event.get(
                    "mitre_tactics"
                )
                or []
            )

            if not techniques:
                continue

            if not tactics:
                tactics = [
                    "Unknown"
                ]

            for technique in techniques:
                for tactic in tactics:
                    key = (
                        technique,
                        tactic,
                        event.get(
                            "process_name"
                        ),
                    )

                    if key in seen:
                        continue

                    seen.add(key)

                    chain.append(
                        {
                            "timestamp":
                                event.get(
                                    "timestamp"
                                ),

                            "stage":
                                tactic,

                            "technique":
                                technique,

                            "process":
                                event.get(
                                    "process_name"
                                ),

                            "command_line":
                                event.get(
                                    "command_line"
                                ),

                            "description":
                                event.get(
                                    "description"
                                ),
                        }
                    )

        return chain

    def _average_score(
        self,
    ) -> float:
        values = self.scores[1:]

        if not values:
            return 0.0

        return round(
            sum(values)
            / len(values),
            2,
        )

    def _confidence(
        self,
    ) -> str:
        if len(self.events) == 1:
            return "low"

        average = self._average_score()

        if average >= 90:
            return "high"

        if average >= 70:
            return "medium"

        return "low"

    def _severity(
        self,
    ) -> str:
        level = self.max_rule_level

        if level is None:
            return "unknown"

        if level >= 12:
            return "critical"

        if level >= 7:
            return "high"

        if level >= 4:
            return "medium"

        return "low"

    def _duration_seconds(
        self,
    ) -> float | None:
        if (
            self.start_time is None
            or self.end_time is None
        ):
            return None

        return round(
            (
                self.end_time
                - self.start_time
            ).total_seconds(),
            3,
        )


def _parse_timestamp(
    value: Any,
) -> datetime | None:
    if not isinstance(
        value,
        str,
    ):
        return None

    value = value.strip()

    if not value:
        return None

    if (
        len(value) >= 5
        and value[-5] in {
            "+",
            "-",
        }
        and value[-3] != ":"
    ):
        value = (
            value[:-2]
            + ":"
            + value[-2:]
        )

    try:
        timestamp = datetime.fromisoformat(
            value.replace(
                "Z",
                "+00:00",
            )
        )
    except ValueError:
        return None

    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(
            tzinfo=timezone.utc
        )

    return timestamp


def _collect(
    events: list[dict[str, Any]],
    field: str,
) -> set[str]:
    result = set()

    for event in events:
        value = event.get(field)

        if value is None:
            continue

        text = str(value).strip()

        if text:
            result.add(text)

    return result


def _collect_lists(
    events: list[dict[str, Any]],
    field: str,
) -> set[str]:
    result = set()

    for event in events:
        values = event.get(field)

        if not isinstance(
            values,
            list,
        ):
            continue

        for value in values:
            if value:
                result.add(
                    str(value)
                )

    return result


def _single_or_list(
    values: set[str],
):
    if not values:
        return None

    ordered = sorted(values)

    if len(ordered) == 1:
        return ordered[0]

    return ordered


def _format_time(
    value: datetime | None,
) -> str | None:
    if value is None:
        return None

    return value.isoformat()


# ==========================================================
# CHáº Y RIÃŠNG CORRELATION AGENT
# ==========================================================

def _resolve_file(
    supplied_path: str | None,
    default_parts: tuple[str, ...],
) -> Path:

    project_root = Path(__file__).resolve().parent.parent

    candidates: list[Path] = []

    if supplied_path:
        requested_path = Path(
            supplied_path
        )

        candidates.extend(
            [
                requested_path,
                Path.cwd() / requested_path,
                project_root / requested_path,
                project_root
                / default_parts[0]
                / requested_path.name,
            ]
        )
    else:
        candidates.extend(
            [
                project_root.joinpath(
                    *default_parts
                ),
                Path.cwd().joinpath(
                    *default_parts
                ),
                Path.cwd().parent.joinpath(
                    *default_parts
                ),
            ]
        )

    for candidate in candidates:
        resolved_candidate = candidate.resolve()

        if resolved_candidate.is_file():
            return resolved_candidate

    searched_paths = "\n".join(
        f"  - {candidate.resolve()}"
        for candidate in candidates
    )

    raise FileNotFoundError(
        "KhÃ´ng tÃ¬m tháº¥y tá»‡p cáº§n thiáº¿t. ÄÃ£ kiá»ƒm tra:\n"
        f"{searched_paths}"
    )


def _prepare_mapped_events(
    alerts_path: Path,
    normalizer: Any,
    mapper: Any,
    maximum_events: int,
) -> list[dict[str, Any]]:

    """Äá»c, chuáº©n hÃ³a vÃ  Ã¡nh xáº¡ log Ä‘á»ƒ lÃ m Ä‘áº§u vÃ o tÆ°Æ¡ng quan."""

    mapped_events: list[dict[str, Any]] = []

    with alerts_path.open(
        "r",
        encoding="utf-8",
    ) as alerts_file:

        for line in alerts_file:
            raw_line = line.strip()

            if not raw_line:
                continue

            try:
                raw_alert = json.loads(
                    raw_line
                )
            except json.JSONDecodeError:
                continue

            if not isinstance(
                raw_alert,
                dict,
            ):
                continue

            normalized_event = normalizer.normalize(
                raw_alert
            )

            mapped_events.append(
                mapper.map_event(
                    normalized_event
                )
            )

            if len(mapped_events) >= maximum_events:
                break

    if not mapped_events:
        raise ValueError(
            "KhÃ´ng tÃ¬m tháº¥y log JSON há»£p lá»‡ "
            f"trong {alerts_path}"
        )

    return mapped_events


def main() -> None:

    argument_parser = argparse.ArgumentParser(
        description=(
            "Cháº¡y riÃªng CorrelationAgent vÃ  hiá»ƒn thá»‹ dá»¯ liá»‡u "
            "trÆ°á»›c/sau khi táº¡o Incident."
        )
    )

    argument_parser.add_argument(
        "alerts_file",
        nargs="?",
        help=(
            "ÄÆ°á»ng dáº«n alerts.json. Náº¿u bá» trá»‘ng, "
            "chÆ°Æ¡ng trÃ¬nh tá»± tÃ¬m ../logs/alerts.json."
        ),
    )

    argument_parser.add_argument(
        "--max-events",
        type=int,
        default=200,
        help="Sá»‘ log tá»‘i Ä‘a dÃ¹ng Ä‘á»ƒ minh há»a, máº·c Ä‘á»‹nh lÃ  200.",
    )

    arguments = argument_parser.parse_args()

    if arguments.max_events < 1:
        argument_parser.error(
            "--max-events pháº£i lá»›n hÆ¡n 0."
        )

    try:
        from normalizer_agent import NormalizerAgent
        from technique_mapper_agent import TechniqueMapperAgent

        alerts_path = _resolve_file(
            arguments.alerts_file,
            (
                "logs",
                "alerts.json",
            ),
        )

        mitre_dictionary_path = _resolve_file(
            None,
            (
                "data",
                "mitre_dictionary.json",
            ),
        )

        sigma_dictionary_path = _resolve_file(
            None,
            (
                "data",
                "sigma_dictionary.json",
            ),
        )

        normalizer_agent = NormalizerAgent()

        mapper_agent = TechniqueMapperAgent(
            mitre_dictionary_path=(
                mitre_dictionary_path
            ),
            sigma_dictionary_path=(
                sigma_dictionary_path
            ),
        )

        mapped_events = _prepare_mapped_events(
            alerts_path=alerts_path,
            normalizer=normalizer_agent,
            mapper=mapper_agent,
            maximum_events=arguments.max_events,
        )

    except (
        FileNotFoundError,
        ImportError,
        OSError,
        ValueError,
    ) as error:
        argument_parser.error(
            str(error)
        )

    print("=" * 78)
    print("CHáº Y RIÃŠNG CORRELATION AGENT")
    print("=" * 78)
    print(f"Tá»‡p Ä‘áº§u vÃ o : {alerts_path}")
    print(f"Sá»‘ log Ä‘á»c  : {len(mapped_events)}")

    correlation_agent = CorrelationAgent()

    correlation_agent.correlate(
        mapped_events,
        show_comparison=True,
    )


if __name__ == "__main__":
    main()