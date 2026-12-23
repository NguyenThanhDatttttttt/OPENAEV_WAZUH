"""MITRE ATT&CK mapper for normalized Wazuh events."""

from __future__ import annotations

import argparse
import fnmatch
import json
import logging
import re

from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


LOGGER = logging.getLogger(__name__)


class TechniqueMapperAgent:

    DEFAULT_MITRE_DICTIONARY = Path(
        "data/mitre_dictionary.json"
    )

    DEFAULT_SIGMA_DICTIONARY = Path(
        "data/sigma_dictionary.json"
    )

    MIN_SIGMA_CONFIDENCE = 0.75
    MAX_SIGMA_MATCHES = 3
    MAX_TECHNIQUES_PER_EVENT = 5

    HIGH_SIGNAL_FIELDS = {
        "commandline",
        "scriptblocktext",
        "image",
        "targetobject",
        "targetfilename",
    }

    FIELD_WEIGHT = {
        "scriptblocktext": 0.36,
        "commandline": 0.34,
        "image": 0.28,
        "targetobject": 0.30,
        "targetfilename": 0.28,
        "parentcommandline": 0.20,
        "parentimage": 0.16,
        "eventid": 0.16,
        "destinationip": 0.15,
        "destinationport": 0.10,
        "sourceip": 0.10,
        "sourceport": 0.06,
        "details": 0.16,
        "originalfilename": 0.12,
    }

    FIELD_ALIASES = {
        "image": (
            "process_image",
            "process_name",
            "image",
        ),
        "originalfilename": (
            "original_filename",
            "originalfilename",
        ),
        "commandline": (
            "command_line",
            "commandline",
        ),
        "parentimage": (
            "parent_image",
            "parent_process_name",
        ),
        "parentcommandline": (
            "parent_command_line",
            "parentcommandline",
        ),
        "targetfilename": (
            "target_filename",
            "file_path",
            "path",
        ),
        "targetobject": (
            "target_object",
            "registry_path",
        ),
        "details": (
            "details",
            "registry_details",
        ),
        "destinationip": (
            "destination_ip",
            "dst_ip",
        ),
        "destinationport": (
            "destination_port",
            "dst_port",
        ),
        "sourceip": (
            "source_ip",
            "src_ip",
        ),
        "sourceport": (
            "source_port",
            "src_port",
        ),
        "eventid": (
            "event_id",
            "eventid",
            "sysmon_event_id",
        ),
        "scriptblocktext": (
            "script_block_text",
            "scriptblocktext",
            "powershell_script",
        ),
    }

    EXCLUDED_SOURCES = {
        "sca",
        "syscollector",
        "vulnerability-detector",
        "wazuh-sca",
        "inventory",
        "heartbeat",
    }

    EXCLUDED_TEXT = (
        "wazuh agent started",
        "wazuh agent stopped",
        "security configuration assessment",
        "sca scan",
        "cis benchmark",
        "syscollector",
        "inventory",
        "vulnerability detector",
        "keepalive",
        "license activation",
    )

    NOISY_SIGMA_TECHNIQUES = {
        "T1003",
        "T1055",
        "T1105",
        "T1112",
        "T1218",
        "T1552.001",
    }

    def __init__(
        self,
        mitre_dictionary_path: str | Path | None = None,
        sigma_dictionary_path: str | Path | None = None,
        minimum_confidence: float | None = None,
    ) -> None:

        self.mitre_dictionary_path = Path(
            mitre_dictionary_path
            or self.DEFAULT_MITRE_DICTIONARY
        )

        self.sigma_dictionary_path = Path(
            sigma_dictionary_path
            or self.DEFAULT_SIGMA_DICTIONARY
        )

        self.minimum_confidence = (
            minimum_confidence
            if minimum_confidence is not None
            else self.MIN_SIGMA_CONFIDENCE
        )

        self.mitre_techniques = (
            self._load_mitre_dictionary()
        )

        self.sigma_rules = (
            self._load_sigma_dictionary()
        )

    def map_events(
        self,
        events: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:

        mapped_events = [
            self.map_event(event)
            for event in events
        ]

        self._enrich_credential_attack_patterns(
            mapped_events
        )

        self._print_mapper_debug(
            mapped_events
        )

        return mapped_events

    def map_event(
        self,
        event: dict[str, Any],
    ) -> dict[str, Any]:

        if not isinstance(event, dict):
            raise TypeError(
                "event must be a dictionary"
            )

        output = deepcopy(event)

        native_techniques = (
            self._normalize_technique_ids(
                output.get("mitre_ids")
                or output.get("mitre_techniques")
                or []
            )
        )

        native_tactics = self._string_list(
            output.get("mitre_tactics")
        )

        original_rule_level = output.get(
            "rule_level"
        )

        self._initialize_output(
            output
        )

        output[
            "native_mitre_techniques"
        ] = native_techniques

        if self._should_exclude(
            output,
            native_techniques,
        ):
            output[
                "mapping_method"
            ] = "excluded_noise"

            return output

        behavior_matches = (
            self._behavior_matches(
                output
            )
        )

        sigma_matches = (
            self._sigma_matches(
                output
            )
        )

        confirmed: dict[
            str,
            dict[str, Any]
        ] = {}

        for match in behavior_matches:

            technique_id = match[
                "technique_id"
            ]

            self._store_best_mapping(
                confirmed,
                technique_id,
                match,
            )

        for match in sigma_matches:

            for raw_technique_id in match[
                "techniques"
            ]:

                technique_id = (
                    self._normalize_technique_id(
                        raw_technique_id
                    )
                )

                if not technique_id:
                    continue

                if not self._allow_sigma_technique(
                    output,
                    technique_id,
                    match,
                    behavior_matches,
                ):
                    continue

                candidate = {
                    "technique_id":
                        technique_id,

                    "confidence":
                        match["confidence"],

                    "source":
                        "sigma",

                    "evidence":
                        match["evidence"],

                    "matched_fields":
                        match["matched_fields"],

                    "sigma_rule_id":
                        match.get(
                            "rule_id"
                        ),

                    "sigma_rule_title":
                        match.get(
                            "rule_title"
                        ),

                    "sigma_level":
                        match.get(
                            "rule_level"
                        ),

                    "tactics":
                        match.get(
                            "tactics"
                        )
                        or [],
                }

                self._store_best_mapping(
                    confirmed,
                    technique_id,
                    candidate,
                )

        for technique_id in native_techniques:

            if technique_id in confirmed:

                mapping = confirmed[
                    technique_id
                ]

                mapping[
                    "source"
                ] = self._merge_source(
                    mapping.get(
                        "source"
                    ),
                    "wazuh",
                )

                mapping[
                    "confidence"
                ] = min(
                    0.99,
                    max(
                        float(
                            mapping.get(
                                "confidence",
                                0.0,
                            )
                        ),
                        0.96,
                    ),
                )

                mapping.setdefault(
                    "evidence",
                    [],
                ).append(
                    "MITRE technique also supplied by Wazuh rule"
                )

                mapping.setdefault(
                    "matched_fields",
                    [],
                ).append(
                    "wazuh_mitre"
                )

                continue

            if self._should_accept_native_only(
                output,
                technique_id,
                original_rule_level,
            ):

                confirmed[
                    technique_id
                ] = {
                    "technique_id":
                        technique_id,

                    "confidence":
                        0.82,

                    "source":
                        "wazuh",

                    "evidence": [
                        (
                            "High-confidence MITRE "
                            "technique supplied by Wazuh rule"
                        )
                    ],

                    "matched_fields": [
                        "wazuh_mitre"
                    ],

                    "sigma_rule_id":
                        None,

                    "sigma_rule_title":
                        None,

                    "sigma_level":
                        None,

                    "tactics":
                        native_tactics,
                }

        confirmed = (
            self._remove_parent_duplicates(
                confirmed
            )
        )

        confirmed = (
            self._limit_mappings(
                confirmed
            )
        )

        mappings = []
        tactics = set()
        evidence = []
        sigma_titles = []

        for technique_id, match in sorted(
            confirmed.items(),
            key=lambda item: (
                float(
                    item[
                        1
                    ].get(
                        "confidence",
                        0.0,
                    )
                )
            ),
            reverse=True,
        ):

            metadata = (
                self.mitre_techniques.get(
                    technique_id,
                    {},
                )
            )

            mapped_tactics = (
                metadata.get(
                    "tactics"
                )
                or match.get(
                    "tactics"
                )
                or []
            )

            tactics.update(
                mapped_tactics
            )

            evidence.extend(
                match.get(
                    "evidence",
                    [],
                )
            )

            if match.get(
                "sigma_rule_title"
            ):
                sigma_titles.append(
                    match[
                        "sigma_rule_title"
                    ]
                )

            mappings.append(
                {
                    "technique_id":
                        technique_id,

                    "technique_name":
                        metadata.get(
                            "name"
                        ),

                    "tactics":
                        mapped_tactics,

                    "confidence":
                        round(
                            float(
                                match.get(
                                    "confidence",
                                    0.0,
                                )
                            ),
                            3,
                        ),

                    "source":
                        match.get(
                            "source"
                        ),

                    "sigma_rule_id":
                        match.get(
                            "sigma_rule_id"
                        ),

                    "sigma_rule_title":
                        match.get(
                            "sigma_rule_title"
                        ),

                    "sigma_level":
                        match.get(
                            "sigma_level"
                        ),

                    "matched_fields":
                        self._unique(
                            match.get(
                                "matched_fields",
                                [],
                            )
                        ),

                    "evidence":
                        self._unique(
                            match.get(
                                "evidence",
                                [],
                            )
                        ),
                }
            )

        output[
            "technique_mapping"
        ] = mappings

        output[
            "mitre_techniques"
        ] = [
            item[
                "technique_id"
            ]
            for item in mappings
        ]

        output[
            "mitre_tactics"
        ] = sorted(
            tactics
        )

        output[
            "mapping_evidence"
        ] = self._unique(
            evidence
        )

        output[
            "matched_sigma_rules"
        ] = self._unique(
            sigma_titles
        )

        output[
            "mapping_confidence"
        ] = max(
            (
                item[
                    "confidence"
                ]
                for item in mappings
            ),
            default=0.0,
        )

        output[
            "technique_detected"
        ] = bool(
            mappings
        )

        sources = {
            item.get(
                "source"
            )
            for item in mappings
            if item.get(
                "source"
            )
        }

        if not mappings:

            output[
                "mapping_method"
            ] = "no_match"

        elif len(sources) == 1:

            output[
                "mapping_method"
            ] = next(
                iter(
                    sources
                )
            )

        else:

            output[
                "mapping_method"
            ] = "combined"

        return output

    def map_event_with_comparison(
        self,
        event: dict[str, Any],
    ) -> dict[str, Any]:

        """Ánh xạ một sự kiện và in dữ liệu trước/sau Mapper."""

        mapped_event = self.map_event(
            event
        )

        self._print_mapping_comparison(
            event_before=event,
            event_after=mapped_event,
        )

        return mapped_event

    def _print_mapping_comparison(
        self,
        event_before: dict[str, Any],
        event_after: dict[str, Any],
    ) -> None:

        """Hiển thị một sự kiện trước và sau ánh xạ MITRE."""

        before_visible = {
            key: value
            for key, value in event_before.items()
            if value not in (
                None,
                "",
                [],
            )
        }

        after_visible = {
            key: value
            for key, value in event_after.items()
            if value not in (
                None,
                "",
                [],
            )
        }

        mapping_fields = {
            "native_mitre_techniques",
            "technique_mapping",
            "mitre_techniques",
            "mitre_tactics",
            "mapping_method",
            "mapping_confidence",
            "mapping_evidence",
            "matched_sigma_rules",
            "technique_detected",
        }

        mapping_result = {
            key: value
            for key, value in after_visible.items()
            if key in mapping_fields
        }

        print("\n" + "=" * 78)
        print("LOG TRƯỚC VÀ SAU KHI QUA TECHNIQUE MAPPER AGENT")
        print("=" * 78)

        print("\n[1] TRƯỚC KHI ÁNH XẠ MITRE ATT&CK")
        print("Dạng dữ liệu: sự kiện phẳng từ NormalizerAgent")
        print("-" * 78)
        print(
            json.dumps(
                before_visible,
                indent=4,
                ensure_ascii=False,
                default=str,
            )
        )

        print("\n[2] KẾT QUẢ ÁNH XẠ ĐƯỢC BỔ SUNG")
        print("Các trường do TechniqueMapperAgent xác định")
        print("-" * 78)
        print(
            json.dumps(
                mapping_result,
                indent=4,
                ensure_ascii=False,
                default=str,
            )
        )

        print("\n[3] SAU KHI ÁNH XẠ MITRE ATT&CK")
        print("Dạng dữ liệu: sự kiện hoàn chỉnh kèm kết quả ánh xạ")
        print("-" * 78)
        print(
            json.dumps(
                after_visible,
                indent=4,
                ensure_ascii=False,
                default=str,
            )
        )

        print("=" * 78)

    def _print_mapper_debug(
        self,
        events: list[dict[str, Any]],
    ) -> None:

        targets = (
            "T1053.005",
            "T1059.001",
            "T1083",
            "T1110",
            "T1110.001",
            "T1110.003",
        )

        counts = {
            technique: 0
            for technique in targets
        }

        scheduled_candidates = []
        directory_candidates = []
        failed_login_candidates = []
        spray_candidates = []
        guessing_candidates = []

        unexpected_targets = {
            "T1055",
            "T1105",
            "T1112",
        }

        unexpected_examples = []

        for event in events:

            techniques = set(
                event.get(
                    "mitre_techniques"
                )
                or []
            )

            for technique in targets:

                if technique in techniques:
                    counts[
                        technique
                    ] += 1

            process = self._lower(
                event.get(
                    "process_name"
                )
            )

            image = self._lower(
                event.get(
                    "process_image"
                )
            )

            command = self._lower(
                event.get(
                    "command_line"
                )
            )

            parent_command = self._lower(
                event.get(
                    "parent_command_line"
                )
            )

            description = self._lower(
                event.get(
                    "description"
                )
            )

            details = self._lower(
                event.get(
                    "details"
                )
            )

            event_source = self._lower(
                event.get(
                    "event_source"
                )
            )

            event_id = str(
                event.get(
                    "event_id"
                )
                or ""
            ).strip()

            text = " ".join(
                (
                    process,
                    image,
                    command,
                    parent_command,
                    description,
                    details,
                    event_source,
                    event_id,
                )
            )

            if (
                "schtasks" in text
                or "scheduledtask" in text
                or "scheduled task" in text
                or "task scheduler" in text
                or event_id in {
                    "106",
                    "140",
                    "141",
                    "200",
                    "201",
                    "4698",
                    "4702",
                }
            ):
                scheduled_candidates.append(
                    event
                )

            if (
                "get-childitem" in text
                or "file and directory discovery"
                in text
                or re.search(
                    r"(^|\s)(dir|tree)(?:\.exe|\.com)?(\s|$)",
                    command,
                )
            ):
                directory_candidates.append(
                    event
                )

            if self._is_failed_login_event(
                event
            ):
                failed_login_candidates.append(
                    event
                )

            if self._is_password_spray(
                text
            ):
                spray_candidates.append(
                    event
                )

            if self._is_password_guessing(
                text
            ):
                guessing_candidates.append(
                    event
                )

            if (
                techniques
                & unexpected_targets
                and len(
                    unexpected_examples
                ) < 10
            ):
                unexpected_examples.append(
                    event
                )

        print(
            "\n"
            + "=" * 60
        )

        print(
            "MAPPER TARGET DEBUG"
        )

        print(
            "=" * 60
        )

        for technique in targets:

            print(
                f"{technique:<10} = "
                f"{counts[technique]}"
            )

        print(
            "\nPotential raw evidence"
        )

        print(
            "-" * 60
        )

        print(
            "Scheduled Task candidates : "
            f"{len(scheduled_candidates)}"
        )

        print(
            "Directory candidates      : "
            f"{len(directory_candidates)}"
        )

        print(
            "Failed login candidates   : "
            f"{len(failed_login_candidates)}"
        )

        print(
            "Password Spray text hits  : "
            f"{len(spray_candidates)}"
        )

        print(
            "Password Guess text hits  : "
            f"{len(guessing_candidates)}"
        )

        if failed_login_candidates:

            source_ips = {
                str(
                    event.get(
                        "source_ip"
                    )
                    or ""
                ).strip()
                for event
                in failed_login_candidates
                if str(
                    event.get(
                        "source_ip"
                    )
                    or ""
                ).strip()
            }

            target_users = {
                str(
                    event.get(
                        "target_username"
                    )
                    or event.get(
                        "username"
                    )
                    or ""
                ).strip().lower()
                for event
                in failed_login_candidates
                if str(
                    event.get(
                        "target_username"
                    )
                    or event.get(
                        "username"
                    )
                    or ""
                ).strip()
            }

            with_source_ip = sum(
                1
                for event
                in failed_login_candidates
                if event.get(
                    "source_ip"
                )
            )

            with_target_user = sum(
                1
                for event
                in failed_login_candidates
                if (
                    event.get(
                        "target_username"
                    )
                    or event.get(
                        "username"
                    )
                )
            )

            print(
                "Failed logins with source_ip   : "
                f"{with_source_ip}"
            )

            print(
                "Failed logins with target_user : "
                f"{with_target_user}"
            )

            print(
                "Unique source_ip               : "
                f"{len(source_ips)}"
            )

            print(
                "Unique target_user             : "
                f"{len(target_users)}"
            )

        def print_samples(
            title: str,
            values: list[
                dict[str, Any]
            ],
        ) -> None:

            print(
                "\n"
                + title
            )

            print(
                "-" * 60
            )

            if not values:

                print(
                    "Không tìm thấy."
                )

                return

            for index, event in enumerate(
                values[:5],
                start=1,
            ):

                print(
                    f"[{index}] timestamp   : "
                    f"{event.get('timestamp')}"
                )

                print(
                    "    event_id    : "
                    f"{event.get('event_id')}"
                )

                print(
                    "    source      : "
                    f"{event.get('event_source')}"
                )

                print(
                    "    description : "
                    f"{event.get('description')}"
                )

                print(
                    "    process     : "
                    f"{event.get('process_name')}"
                )

                print(
                    "    command     : "
                    f"{event.get('command_line')}"
                )

                print(
                    "    source_ip   : "
                    f"{event.get('source_ip')}"
                )

                print(
                    "    username    : "
                    f"{event.get('username')}"
                )

                print(
                    "    target_user : "
                    f"{event.get('target_username')}"
                )

                print(
                    "    native      : "
                    f"{event.get('native_mitre_techniques')}"
                )

                print(
                    "    mapped      : "
                    f"{event.get('mitre_techniques')}"
                )

                print(
                    "    method      : "
                    f"{event.get('mapping_method')}"
                )

        print_samples(
            "Scheduled Task evidence samples",
            scheduled_candidates,
        )

        print_samples(
            "Directory Discovery evidence samples",
            directory_candidates,
        )

        print_samples(
            "Failed-login evidence samples",
            failed_login_candidates,
        )

        if unexpected_examples:

            print(
                "\nUnexpected technique mapping samples"
            )

            print(
                "-" * 60
            )

            for index, event in enumerate(
                unexpected_examples,
                start=1,
            ):

                print(
                    f"[{index}] "
                    f"process="
                    f"{event.get('process_name')} "
                    f"command="
                    f"{event.get('command_line')}"
                )

                for mapping in (
                    event.get(
                        "technique_mapping"
                    )
                    or []
                ):

                    if (
                        mapping.get(
                            "technique_id"
                        )
                        in unexpected_targets
                    ):

                        print(
                            "    "
                            + json.dumps(
                                mapping,
                                ensure_ascii=False,
                                default=str,
                            )
                        )

        print(
            "=" * 60
            + "\n"
        )

    def _behavior_matches(
        self,
        event: dict[str, Any],
    ) -> list[dict[str, Any]]:

        matches = []

        process = self._lower(
            event.get(
                "process_name"
            )
        )

        image = self._lower(
            event.get(
                "process_image"
            )
        )

        command = self._lower(
            event.get(
                "command_line"
            )
        )

        parent_command = self._lower(
            event.get(
                "parent_command_line"
            )
        )

        description = self._lower(
            event.get(
                "description"
            )
        )

        target_object = self._lower(
            event.get(
                "target_object"
            )
        )

        target_file = self._lower(
            event.get(
                "target_filename"
            )
        )

        details = self._lower(
            event.get(
                "details"
            )
        )

        event_source = self._lower(
            event.get(
                "event_source"
            )
        )

        event_id = str(
            event.get(
                "event_id"
            )
            or ""
        ).strip()

        full_text = " ".join(
            (
                process,
                image,
                command,
                parent_command,
                description,
                target_object,
                target_file,
                details,
            )
        )

        if self._is_powershell(
            process,
            image,
            command,
        ):

            matches.append(
                self._behavior_mapping(
                    "T1059.001",
                    0.96,
                    (
                        "PowerShell execution "
                        "confirmed"
                    ),
                    [
                        "process_name",
                        "command_line",
                    ],
                )
            )

        if self._is_scheduled_task(
            process,
            command,
            description,
            event_source,
            event_id,
        ):

            matches.append(
                self._behavior_mapping(
                    "T1053.005",
                    0.97,
                    (
                        "Scheduled Task activity "
                        "confirmed"
                    ),
                    [
                        "process_name",
                        "command_line",
                        "event_source",
                        "event_id",
                    ],
                )
            )

        if self._is_directory_discovery(
            process,
            command,
            description,
        ):

            matches.append(
                self._behavior_mapping(
                    "T1083",
                    0.94,
                    (
                        "File and directory "
                        "discovery behavior confirmed"
                    ),
                    [
                        "process_name",
                        "command_line",
                    ],
                )
            )

        if self._is_password_spray(
            full_text
        ):

            matches.append(
                self._behavior_mapping(
                    "T1110.003",
                    0.97,
                    (
                        "Password spraying "
                        "behavior confirmed"
                    ),
                    [
                        "command_line",
                        "description",
                    ],
                )
            )

        if self._is_password_guessing(
            full_text
        ):

            matches.append(
                self._behavior_mapping(
                    "T1110.001",
                    0.96,
                    (
                        "Password guessing "
                        "behavior confirmed"
                    ),
                    [
                        "command_line",
                        "description",
                    ],
                )
            )

        if (
            event_id == "4625"
            and self._looks_like_authentication_failure(
                event
            )
        ):

            matches.append(
                self._behavior_mapping(
                    "T1110",
                    0.76,
                    (
                        "Windows failed-logon "
                        "event detected"
                    ),
                    [
                        "event_id"
                    ],
                )
            )

        if (
            process
            == "whoami.exe"
            or re.search(
                r"(^|\s|\\)whoami(?:\.exe)?(\s|$)",
                command,
            )
        ):

            matches.append(
                self._behavior_mapping(
                    "T1033",
                    0.95,
                    (
                        "System owner/user "
                        "discovery via whoami"
                    ),
                    [
                        "process_name",
                        "command_line",
                    ],
                )
            )

        if self._is_registry_modification(
            event,
            target_object,
        ):

            matches.append(
                self._behavior_mapping(
                    "T1112",
                    0.91,
                    (
                        "Registry modification "
                        "behavior confirmed"
                    ),
                    [
                        "target_object",
                        "event_id",
                    ],
                )
            )

        return (
            self._deduplicate_behavior_matches(
                matches
            )
        )

    def _sigma_matches(
        self,
        event: dict[str, Any],
    ) -> list[dict[str, Any]]:

        matches = []

        for rule in self.sigma_rules:

            result = self._evaluate_rule(
                event,
                rule,
            )

            if (
                result is not None
                and result[
                    "confidence"
                ] >= self.minimum_confidence
            ):

                matches.append(
                    result
                )

        matches.sort(
            key=lambda item: (
                item[
                    "confidence"
                ],
                item[
                    "matched_field_count"
                ],
                item[
                    "matched_pattern_count"
                ],
            ),
            reverse=True,
        )

        return matches[
            :self.MAX_SIGMA_MATCHES
        ]

    def _evaluate_rule(
        self,
        event: dict[str, Any],
        rule: dict[str, Any],
    ) -> dict[str, Any] | None:

        patterns = (
            rule.get(
                "patterns"
            )
            or []
        )

        if not patterns:
            return None

        matched_fields = set()
        matched_patterns = 0
        evidence = []
        field_score = 0.0

        for pattern in patterns:

            if not isinstance(
                pattern,
                dict,
            ):
                continue

            field = str(
                pattern.get(
                    "field",
                    "",
                )
            ).lower()

            expected = str(
                pattern.get(
                    "value",
                    "",
                )
            )

            modifier = str(
                pattern.get(
                    "modifier",
                    "",
                )
            ).lower()

            actual_values = (
                self._event_values(
                    event,
                    field,
                )
            )

            if not actual_values:
                continue
    #kiểm tra xem có ít nhất một giá trị thực tế (actual)
    #  nào trong actual_values khớp với giá trị mong đợi (expected) hay không
            matched = any(
                self._matches(
                    actual,
                    expected,
                    modifier,
                )
                for actual
                in actual_values
            )

            if not matched:
                continue

            matched_patterns += 1

            if (
                field
                not in matched_fields
            ):

                field_score += (
                    self.FIELD_WEIGHT.get(
                        field,
                        0.05,
                    )
                )

            matched_fields.add(     #nếu chưa từng thêm vào set matched 
                field                #thì sẽ add vào set matched_fields để tính toán sau này
            )

            evidence.append(
                (
                    f"{field} matched "
                    f"{expected!r}"
                )
            )

        if not matched_fields:
            return None

        high_signal_matches = (
            matched_fields
            & self.HIGH_SIGNAL_FIELDS
        )

        if not high_signal_matches:
            return None

        matched_field_count = len(
            matched_fields
        )

        total_patterns = max(
            len(
                patterns
            ),
            1,
        )

        coverage = (
            matched_patterns
            / total_patterns
        )

        if matched_field_count < 2:

            if not (
                matched_field_count == 1
                and self._single_field_sigma_allowed(
                    matched_fields,
                    event,
                    rule,
                )
            ):

                return None

        if (
            total_patterns >= 4
            and coverage < 0.50
        ):

            return None

        field_quality = min(
            field_score,
            1.0,
        )

        coverage_score = min(
            coverage,
            1.0,
        )

        field_diversity = min(
            matched_field_count
            / 4.0,
            1.0,
        )

        confidence = (
            field_quality
            * 0.40
            + coverage_score
            * 0.35
            + field_diversity
            * 0.25
        )

        if (
            confidence
            < self.minimum_confidence
        ):

            return None

        return {
            "rule_id":
                rule.get(
                    "id"
                ),

            "rule_title":
                (
                    rule.get(
                        "title"
                    )
                    or "<untitled Sigma rule>"
                ),

            "rule_level":
                rule.get(
                    "level"
                ),

            "techniques":
                self._string_list(
                    rule.get(
                        "techniques"
                    )
                ),

            "tactics":
                self._string_list(
                    rule.get(
                        "tactics"
                    )
                ),

            "confidence":
                round(
                    confidence,
                    3,
                ),

            "matched_fields":
                sorted(
                    matched_fields
                ),

            "matched_field_count":
                matched_field_count,

            "matched_pattern_count":
                matched_patterns,

            "coverage":
                round(
                    coverage,
                    3,
                ),

            "field_score":
                round(
                    field_score,
                    3,
                ),

            "field_quality":
                round(
                    field_quality,
                    3,
                ),

            "field_diversity":
                round(
                    field_diversity,
                    3,
                ),

            "evidence":
                self._unique(
                    evidence
                ),
        }

    def _allow_sigma_technique(
        self,
        event: dict[str, Any],
        technique_id: str,
        sigma_match: dict[str, Any],
        behavior_matches: list[
            dict[str, Any]
        ],
    ) -> bool:

        behavior_ids = {
            item.get(
                "technique_id"
            )
            for item
            in behavior_matches
            if item.get(
                "technique_id"
            )
        }

        if technique_id in behavior_ids:
            return True

        confidence = float(
            sigma_match.get(
                "confidence",
                0.0,
            )
        )

        matched_fields = set(
            sigma_match.get(
                "matched_fields",
                [],
            )
        )

        if (
            technique_id
            in self.NOISY_SIGMA_TECHNIQUES
        ):

            return (
                confidence >= 0.92
                and len(
                    matched_fields
                ) >= 3
                and bool(
                    matched_fields
                    & {
                        "commandline",
                        "targetobject",
                        "targetfilename",
                    }
                )
            )

        return (
            confidence
            >= self.minimum_confidence
        )

    def _single_field_sigma_allowed(
        self,
        matched_fields: set[str],
        event: dict[str, Any],
        rule: dict[str, Any],
    ) -> bool:

        field = next(
            iter(
                matched_fields
            )
        )

        if field not in {
            "commandline",
            "scriptblocktext",
            "targetobject",
        }:

            return False

        level = str(
            rule.get(
                "level",
                "",
            )
        ).lower()

        if level not in {
            "high",
            "critical",
        }:

            return False

        rule_techniques = (
            self._normalize_technique_ids(
                rule.get(
                    "techniques"
                )
                or []
            )
        )

        behavior_ids = {
            match[
                "technique_id"
            ]
            for match
            in self._behavior_matches(
                event
            )
        }

        return bool(
            set(
                rule_techniques
            )
            & behavior_ids
        )

    def _should_accept_native_only(
        self,
        event: dict[str, Any],
        technique_id: str,
        rule_level: Any,
    ) -> bool:

        try:

            level = int(
                rule_level
                or 0
            )

        except (
            TypeError,
            ValueError,
        ):

            level = 0

        if level < 10:
            return False

        high_signal_present = any(
            (
                event.get(
                    "command_line"
                ),
                event.get(
                    "process_name"
                ),
                event.get(
                    "target_object"
                ),
                event.get(
                    "target_filename"
                ),
            )
        )

        if not high_signal_present:
            return False

        if technique_id in {
            "T1059",
            "T1110",
        }:

            return False

        return True

    def _should_exclude(
        self,
        event: dict[str, Any],
        native_techniques: list[str],
    ) -> bool:

        source = str(
            event.get(
                "event_source"
            )
            or event.get(
                "source"
            )
            or event.get(
                "module"
            )
            or ""
        ).casefold()

        text = " ".join(
            str(
                event.get(
                    key
                )
                or ""
            )
            for key in (
                "description",
                "message",
                "full_log",
            )
        ).casefold()

        if source in self.EXCLUDED_SOURCES:
            return True

        if any(
            fragment in text
            for fragment
            in self.EXCLUDED_TEXT
        ):

            return True

        behavior_fields = (
            "process_name",
            "process_image",
            "command_line",
            "target_filename",
            "target_object",
            "destination_ip",
            "source_ip",
            "event_id",
        )

        if native_techniques:
            return False

        return not any(
            event.get(
                field
            )
            for field
            in behavior_fields
        )

    @staticmethod
    def _is_powershell(
        process: str,
        image: str,
        command: str,
    ) -> bool:

        return (
            process in {
                "powershell.exe",
                "pwsh.exe",
            }
            or image.endswith(
                "\\powershell.exe"
            )
            or image.endswith(
                "\\pwsh.exe"
            )
            or bool(
                re.search(
                    (
                        r"(^|\s)"
                        r"(powershell|pwsh)"
                        r"(?:\.exe)?"
                        r"(\s|$)"
                    ),
                    command,
                )
            )
        )

    @staticmethod
    def _is_scheduled_task(
        process: str,
        command: str,
        description: str,
        event_source: str,
        event_id: str,
    ) -> bool:

        if process == "schtasks.exe":
            return True

        command_indicators = (
            "schtasks /create",
            "schtasks.exe /create",
            "register-scheduledtask",
            "new-scheduledtask ",
            "new-scheduledtaskaction",
            "new-scheduledtasktrigger",
            "set-scheduledtask",
            "start-scheduledtask",
        )

        if any(
            indicator in command
            for indicator
            in command_indicators
        ):

            return True

        task_scheduler_source = (
            "taskscheduler"
            in event_source
            or "task scheduler"
            in event_source
        )

        task_event_ids = {
            "106",
            "140",
            "141",
            "200",
            "201",
            "4698",
            "4702",
        }

        if (
            task_scheduler_source
            and event_id
            in task_event_ids
        ):

            return True

        if event_id in {
            "4698",
            "4702",
        }:

            return True

        text = (
            description
            + " "
            + command
        )

        return (
            (
                "scheduled task"
                in text
                or "task scheduler"
                in text
            )
            and any(
                keyword in text
                for keyword in (
                    "created",
                    "registered",
                    "executed",
                    "started",
                    "updated",
                )
            )
        )

    @staticmethod
    def _is_directory_discovery(
        process: str,
        command: str,
        description: str,
    ) -> bool:

        command = command.strip()

        if process in {
            "tree.exe",
            "tree.com",
        }:

            return True

        powershell_patterns = (
            r"\bget-childitem\b",
            r"\bgci\b",
            r"\bget-item\b",
            r"\bget-itemproperty\b",
            r"\bget-acl\b",
            r"\bresolve-path\b",
            r"\btest-path\b",
            r"\[system\.io\.directory\]",
            r"\[io\.directory\]",
            r"directory::getfiles",
            r"directory::getdirectories",
        )

        if any(
            re.search(
                pattern,
                command,
                re.IGNORECASE,
            )
            for pattern
            in powershell_patterns
        ):

            return True

        if process == "cmd.exe":

            cmd_patterns = (
                r"(^|\s)dir(\s|$)",
                r"(^|\s)tree(\s|$)",
            )

            if any(
                re.search(
                    pattern,
                    command,
                    re.IGNORECASE,
                )
                for pattern
                in cmd_patterns
            ):

                return True

        if re.search(
            (
                r"(^|\s)"
                r"(dir|tree)"
                r"(?:\.exe|\.com)?"
                r"(\s|$)"
            ),
            command,
            re.IGNORECASE,
        ):

            return True

        return (
            "file and directory discovery"
            in description
        )

    @staticmethod
    def _is_password_spray(
        text: str,
    ) -> bool:

        indicators = (
            "domainpasswordspray",
            "invoke-domainpasswordspray",
            "passwordspray",
            "password spray",
            "password spraying",
        )

        return any(
            indicator in text
            for indicator
            in indicators
        )

    @staticmethod
    def _is_password_guessing(
        text: str,
    ) -> bool:

        if (
            "password spray"
            in text
            or "passwordspray"
            in text
        ):

            return False

        indicators = (
            "password guessing",
            "brute force credentials",
            "brute-force credentials",
            "brute force password",
            "bruteforce password",
            "brute-force password",
        )

        return any(
            indicator in text
            for indicator
            in indicators
        )

    @staticmethod
    def _is_registry_modification(
        event: dict[str, Any],
        target_object: str,
    ) -> bool:

        if not target_object:
            return False

        registry_path = any(
            indicator in target_object
            for indicator in (
                "\\registry\\",
                "hkey_",
                "hkcu\\",
                "hklm\\",
            )
        )

        if not registry_path:
            return False

        event_id = str(
            event.get(
                "event_id"
            )
            or ""
        )

        event_type = str(
            event.get(
                "event_type"
            )
            or ""
        ).casefold()

        if event_id in {
            "12",
            "13",
            "14",
        }:

            return True

        return any(
            word in event_type
            for word in (
                "setvalue",
                "createkey",
                "deletekey",
                "deletevalue",
                "renamekey",
            )
        )

    def _enrich_credential_attack_patterns(
        self,
        events: list[dict[str, Any]],
    ) -> None:

        candidates = []

        for index, event in enumerate(
            events
        ):

            if not self._is_failed_login_event(
                event
            ):

                continue

            timestamp = (
                self._parse_event_time(
                    event.get(
                        "timestamp"
                    )
                )
            )

            if timestamp is None:
                continue

            source_ip = str(
                event.get(
                    "source_ip"
                )
                or ""
            ).strip()

            target_user = str(
                event.get(
                    "target_username"
                )
                or event.get(
                    "username"
                )
                or ""
            ).strip().lower()

            candidates.append(
                {
                    "index":
                        index,

                    "timestamp":
                        timestamp,

                    "source_ip":
                        source_ip,

                    "target_user":
                        target_user,
                }
            )

        candidates.sort(
            key=lambda item:
                item[
                    "timestamp"
                ]
        )

        window_seconds = 300

        for current in candidates:

            related = []

            for other in candidates:

                delta = abs(
                    (
                        other[
                            "timestamp"
                        ]
                        - current[
                            "timestamp"
                        ]
                    ).total_seconds()
                )

                if (
                    delta
                    > window_seconds
                ):

                    continue

                if (
                    current[
                        "source_ip"
                    ]
                    and other[
                        "source_ip"
                    ]
                    and current[
                        "source_ip"
                    ]
                    != other[
                        "source_ip"
                    ]
                ):

                    continue

                related.append(
                    other
                )

            if len(
                related
            ) < 3:

                continue

            users = {
                item[
                    "target_user"
                ]
                for item
                in related
                if item[
                    "target_user"
                ]
            }

            same_user_events = [
                item
                for item
                in related
                if (
                    current[
                        "target_user"
                    ]
                    and item[
                        "target_user"
                    ]
                    == current[
                        "target_user"
                    ]
                )
            ]

            if len(
                users
            ) >= 3:

                for item in related:

                    self._add_detected_technique(
                        events[
                            item[
                                "index"
                            ]
                        ],
                        technique_id=(
                            "T1110.003"
                        ),
                        confidence=0.96,
                        source=(
                            "behavior_correlation"
                        ),
                        evidence=(
                            "Multiple failed logons "
                            "against different accounts "
                            "from the same source "
                            "within 5 minutes"
                        ),
                    )

            elif len(
                same_user_events
            ) >= 3:

                for item in same_user_events:

                    self._add_detected_technique(
                        events[
                            item[
                                "index"
                            ]
                        ],
                        technique_id=(
                            "T1110.001"
                        ),
                        confidence=0.95,
                        source=(
                            "behavior_correlation"
                        ),
                        evidence=(
                            "Repeated failed logons "
                            "against the same account "
                            "within 5 minutes"
                        ),
                    )

        for event in events:

            self._remove_parent_technique(
                event,
                "T1110",
            )

    def _is_failed_login_event(
        self,
        event: dict[str, Any],
    ) -> bool:

        event_id = str(
            event.get(
                "event_id"
            )
            or ""
        ).strip()

        if event_id == "4625":
            return True

        techniques = {
            str(
                item
            )
            for item in (
                event.get(
                    "mitre_techniques"
                )
                or []
            )
        }

        if "T1110" in techniques:
            return True

        text = " ".join(
            str(
                event.get(
                    field
                )
                or ""
            )
            for field in (
                "description",
                "details",
                "full_log",
            )
        ).lower()

        return any(
            indicator in text
            for indicator in (
                "failed logon",
                "logon failure",
                "bad password",
                "unknown user",
                "authentication failure",
            )
        )

    def _add_detected_technique(
        self,
        event: dict[str, Any],
        technique_id: str,
        confidence: float,
        source: str,
        evidence: str,
    ) -> None:

        metadata = (
            self.mitre_techniques.get(
                technique_id,
                {},
            )
        )

        mappings = event.setdefault(
            "technique_mapping",
            [],
        )

        for mapping in mappings:

            if (
                mapping.get(
                    "technique_id"
                )
                == technique_id
            ):

                if confidence > float(
                    mapping.get(
                        "confidence",
                        0.0,
                    )
                ):

                    mapping[
                        "confidence"
                    ] = confidence

                return

        mapping = {
            "technique_id":
                technique_id,

            "technique_name":
                metadata.get(
                    "name"
                ),

            "tactics":
                metadata.get(
                    "tactics",
                    [],
                ),

            "confidence":
                confidence,

            "source":
                source,

            "sigma_rule_id":
                None,

            "sigma_rule_title":
                None,

            "sigma_level":
                None,

            "matched_fields": [
                "source_ip",
                "target_username",
                "timestamp",
            ],

            "evidence": [
                evidence
            ],
        }

        mappings.append(
            mapping
        )

        techniques = event.setdefault(
            "mitre_techniques",
            [],
        )

        if (
            technique_id
            not in techniques
        ):

            techniques.append(
                technique_id
            )

        tactics = event.setdefault(
            "mitre_tactics",
            [],
        )

        for tactic in metadata.get(
            "tactics",
            [],
        ):

            if tactic not in tactics:

                tactics.append(
                    tactic
                )

        evidence_list = (
            event.setdefault(
                "mapping_evidence",
                [],
            )
        )

        if evidence not in evidence_list:

            evidence_list.append(
                evidence
            )

        event[
            "technique_detected"
        ] = True

        event[
            "mapping_confidence"
        ] = max(
            float(
                event.get(
                    "mapping_confidence",
                    0.0,
                )
            ),
            confidence,
        )

        method = event.get(
            "mapping_method"
        )

        if method in {
            None,
            "",
            "no_match",
        }:

            event[
                "mapping_method"
            ] = source

        elif source not in str(
            method
        ):

            event[
                "mapping_method"
            ] = (
                f"{method}+{source}"
            )

    @staticmethod
    def _remove_parent_technique(
        event: dict[str, Any],
        parent_id: str,
    ) -> None:

        techniques = event.get(
            "mitre_techniques"
        )

        if not isinstance(
            techniques,
            list,
        ):

            return

        has_child = any(
            str(
                item
            ).startswith(
                parent_id
                + "."
            )
            for item
            in techniques
        )

        if not has_child:
            return

        event[
            "mitre_techniques"
        ] = [
            item
            for item in techniques
            if item != parent_id
        ]

        mappings = event.get(
            "technique_mapping"
        )

        if isinstance(
            mappings,
            list,
        ):

            event[
                "technique_mapping"
            ] = [
                item
                for item
                in mappings
                if not (
                    isinstance(
                        item,
                        dict,
                    )
                    and item.get(
                        "technique_id"
                    )
                    == parent_id
                )
            ]

    def _behavior_mapping(
        self,
        technique_id: str,
        confidence: float,
        evidence: str,
        matched_fields: list[str],
    ) -> dict[str, Any]:

        metadata = (
            self.mitre_techniques.get(
                technique_id,
                {},
            )
        )

        return {
            "technique_id":
                technique_id,

            "confidence":
                confidence,

            "source":
                "behavior_rule",

            "evidence": [
                evidence
            ],

            "matched_fields":
                matched_fields,

            "sigma_rule_id":
                None,

            "sigma_rule_title":
                None,

            "sigma_level":
                None,

            "tactics":
                metadata.get(
                    "tactics",
                    [],
                ),
        }

    def _remove_parent_duplicates(
        self,
        mappings: dict[
            str,
            dict[str, Any]
        ],
    ) -> dict[
        str,
        dict[str, Any]
    ]:

        result = dict(
            mappings
        )

        for technique_id in list(
            result
        ):

            if "." not in technique_id:
                continue

            parent = (
                technique_id.split(
                    ".",
                    1,
                )[0]
            )

            if parent in result:

                del result[
                    parent
                ]

        return result

    def _limit_mappings(
        self,
        mappings: dict[
            str,
            dict[str, Any]
        ],
    ) -> dict[
        str,
        dict[str, Any]
    ]:

        ordered = sorted(
            mappings.items(),
            key=lambda item: (
                self._source_priority(
                    item[
                        1
                    ].get(
                        "source"
                    )
                ),
                float(
                    item[
                        1
                    ].get(
                        "confidence",
                        0.0,
                    )
                ),
            ),
            reverse=True,
        )

        return dict(
            ordered[
                :self.MAX_TECHNIQUES_PER_EVENT
            ]
        )

    @staticmethod
    def _source_priority(
        source: Any,
    ) -> int:

        text = str(
            source
            or ""
        )

        if (
            "behavior_rule"
            in text
            and "wazuh"
            in text
        ):
            return 5

        if (
            "behavior_correlation"
            in text
        ):
            return 5

        if "behavior_rule" in text:
            return 4

        if "sigma" in text:
            return 3

        if "wazuh" in text:
            return 2

        return 1

    @staticmethod
    def _merge_source(
        first: Any,
        second: str,
    ) -> str:

        values = set()

        if first:

            values.update(
                str(
                    first
                ).split(
                    "+"
                )
            )

        values.add(
            second
        )

        return "+".join(
            sorted(
                values
            )
        )

    @staticmethod
    def _store_best_mapping(
        technique_map: dict[
            str,
            dict[str, Any]
        ],
        technique_id: str,
        candidate: dict[str, Any],
    ) -> None:

        previous = (
            technique_map.get(
                technique_id
            )
        )

        if previous is None:

            technique_map[
                technique_id
            ] = candidate

            return

        if (
            candidate.get(
                "confidence",
                0.0,
            )
            > previous.get(
                "confidence",
                0.0,
            )
        ):

            technique_map[
                technique_id
            ] = candidate

    def _event_values(
        self,
        event: dict[str, Any],
        sigma_field: str,
    ) -> list[str]:

        values = []

        aliases = (
            self.FIELD_ALIASES.get(
                sigma_field,
                (
                    sigma_field,
                ),
            )
        )

        for alias in aliases:

            value = event.get(
                alias
            )

            if value is None:
                continue

            if isinstance(
                value,
                list,
            ):

                values.extend(
                    str(
                        item
                    )
                    for item
                    in value
                    if item is not None
                )

            else:

                values.append(
                    str(
                        value
                    )
                )

        return self._unique(
            values
        )

    @staticmethod
    def _matches(
        actual: str,
        expected: str,
        modifier: str,
    ) -> bool:

        actual_cf = (
            actual.casefold()
        )

        expected_cf = (
            expected.casefold()
        )

        modifiers = {
            item
            for item
            in modifier.split(
                "|"
            )
            if item
        }

        if not expected_cf:
            return False

        if "re" in modifiers:

            try:

                return bool(
                    re.search(
                        expected,
                        actual,
                        re.IGNORECASE,
                    )
                )

            except re.error:

                return False

        if "contains" in modifiers:

            return (
                expected_cf
                in actual_cf
            )

        if "startswith" in modifiers:

            return (
                actual_cf.startswith(
                    expected_cf
                )
            )

        if "endswith" in modifiers:

            return (
                actual_cf.endswith(
                    expected_cf
                )
            )

        if (
            "*"
            in expected
            or "?"
            in expected
        ):

            return (
                fnmatch.fnmatch(
                    actual_cf,
                    expected_cf,
                )
            )

        return (
            actual_cf
            == expected_cf
        )

    def _looks_like_authentication_failure(
        self,
        event: dict[str, Any],
    ) -> bool:

        text = " ".join(
            str(
                event.get(
                    field
                )
                or ""
            ).casefold()
            for field in (
                "description",
                "full_log",
                "details",
            )
        )

        return any(
            indicator in text
            for indicator in (
                "failed",
                "failure",
                "unknown user",
                "bad password",
                "logon failure",
                "authentication failure",
            )
        )

    def _load_mitre_dictionary(
        self,
    ) -> dict[
        str,
        dict[str, Any]
    ]:

        data = json.loads(
            self.mitre_dictionary_path.read_text(
                encoding="utf-8"
            )
        )

        techniques = data.get(
            "techniques"
        )

        if not isinstance(
            techniques,
            dict,
        ):

            raise ValueError(
                (
                    "MITRE dictionary must "
                    "contain a 'techniques' object"
                )
            )

        return techniques

    def _load_sigma_dictionary(
        self,
    ) -> list[
        dict[str, Any]
    ]:

        data = json.loads(
            self.sigma_dictionary_path.read_text(
                encoding="utf-8"
            )
        )

        rules = data.get(
            "rules"
        )

        if not isinstance(
            rules,
            list,
        ):

            raise ValueError(
                (
                    "Sigma dictionary must "
                    "contain a 'rules' list"
                )
            )

        return [
            rule
            for rule in rules
            if (
                isinstance(
                    rule,
                    dict,
                )
                and rule.get(
                    "techniques"
                )
                and rule.get(
                    "patterns"
                )
            )
        ]

    @staticmethod
    def _initialize_output(
        event: dict[str, Any],
    ) -> None:

        event[
            "native_mitre_techniques"
        ] = []

        event[
            "mitre_techniques"
        ] = []

        event[
            "mitre_tactics"
        ] = []

        event[
            "mapping_confidence"
        ] = 0.0

        event[
            "mapping_evidence"
        ] = []

        event[
            "matched_sigma_rules"
        ] = []

        event[
            "technique_mapping"
        ] = []

        event[
            "technique_detected"
        ] = False

        event[
            "mapping_method"
        ] = "no_match"

        event[
            "malicious"
        ] = None

    def _normalize_technique_ids(
        self,
        value: Any,
    ) -> list[str]:

        result = []

        for item in self._string_list(
            value
        ):

            technique = (
                self._normalize_technique_id(
                    item
                )
            )

            if technique:

                result.append(
                    technique
                )

        return self._unique(
            result
        )

    @staticmethod
    def _normalize_technique_id(
        value: Any,
    ) -> str | None:

        if value is None:
            return None

        text = str(
            value
        ).strip().upper()

        if ":" in text:

            text = (
                text.split(
                    ":",
                    1,
                )[0].strip()
            )

        if not re.fullmatch(
            r"T\d{4}(?:\.\d{3})?",
            text,
        ):

            return None

        return text

    @staticmethod
    def _string_list(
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

        if isinstance(
            value,
            (
                list,
                tuple,
                set,
            ),
        ):

            return [
                str(
                    item
                )
                for item
                in value
                if item is not None
            ]

        return [
            str(
                value
            )
        ]

    @staticmethod
    def _lower(
        value: Any,
    ) -> str:

        return str(
            value
            or ""
        ).strip().casefold()

    @staticmethod
    def _unique(
        values: list[str],
    ) -> list[str]:

        return list(
            dict.fromkeys(
                values
            )
        )

    @staticmethod
    def _deduplicate_behavior_matches(
        matches: list[
            dict[str, Any]
        ],
    ) -> list[
        dict[str, Any]
    ]:

        result = {}

        for match in matches:

            technique_id = match.get(
                "technique_id"
            )

            if not technique_id:
                continue

            previous = result.get(
                technique_id
            )

            if (
                previous is None
                or match.get(
                    "confidence",
                    0.0,
                )
                > previous.get(
                    "confidence",
                    0.0,
                )
            ):

                result[
                    technique_id
                ] = match

        return list(
            result.values()
        )

    @staticmethod
    def _parse_event_time(
        value: Any,
    ) -> datetime | None:

        if not isinstance(
            value,
            str,
        ):

            return None

        text = value.strip()

        if not text:
            return None

        if (
            len(
                text
            ) >= 5
            and text[
                -5
            ] in {
                "+",
                "-",
            }
            and text[
                -3
            ] != ":"
        ):

            text = (
                text[
                    :-2
                ]
                + ":"
                + text[
                    -2:
                ]
            )

        try:

            result = (
                datetime.fromisoformat(
                    text.replace(
                        "Z",
                        "+00:00",
                    )
                )
            )

        except ValueError:

            return None

        if result.tzinfo is None:

            result = (
                result.replace(
                    tzinfo=timezone.utc
                )
            )

        return result


# ==========================================================
# CHẠY RIÊNG TECHNIQUE MAPPER AGENT
# ==========================================================

def _resolve_project_file(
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
        "Không tìm thấy tệp cần thiết. Đã kiểm tra:\n"
        f"{searched_paths}"
    )


def _find_mapping_sample(
    alerts_path: Path,
    normalizer: Any,
    mapper: TechniqueMapperAgent,
) -> tuple[dict[str, Any], dict[str, Any], int]:

    """Tìm sự kiện đầu tiên có kết quả ánh xạ kỹ thuật."""

    fallback: tuple[
        dict[str, Any],
        dict[str, Any],
        int,
    ] | None = None

    with alerts_path.open(
        "r",
        encoding="utf-8",
    ) as alerts_file:

        for line_number, line in enumerate(
            alerts_file,
            start=1,
        ):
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
                raw_alert,
                show_comparison=False,
            )

            mapped_event = mapper.map_event(
                normalized_event
            )

            if fallback is None:
                fallback = (
                    normalized_event,
                    mapped_event,
                    line_number,
                )

            if mapped_event.get(
                "technique_detected"
            ):
                return (
                    normalized_event,
                    mapped_event,
                    line_number,
                )

    if fallback is not None:
        return fallback

    raise ValueError(
        "Không tìm thấy JSON Object hợp lệ "
        f"trong {alerts_path}"
    )


def main() -> None:

    argument_parser = argparse.ArgumentParser(
        description=(
            "Chạy riêng TechniqueMapperAgent và hiển thị "
            "một log trước/sau khi ánh xạ MITRE ATT&CK."
        )
    )

    argument_parser.add_argument(
        "alerts_file",
        nargs="?",
        help=(
            "Đường dẫn alerts.json. Nếu bỏ trống, "
            "chương trình tự tìm ../logs/alerts.json."
        ),
    )

    arguments = argument_parser.parse_args()

    try:
        from normalizer_agent import NormalizerAgent

        alerts_path = _resolve_project_file(
            arguments.alerts_file,
            (
                "logs",
                "alerts.json",
            ),
        )

        mitre_dictionary_path = _resolve_project_file(
            None,
            (
                "data",
                "mitre_dictionary.json",
            ),
        )

        sigma_dictionary_path = _resolve_project_file(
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

        (
            normalized_event,
            mapped_event,
            line_number,
        ) = _find_mapping_sample(
            alerts_path=alerts_path,
            normalizer=normalizer_agent,
            mapper=mapper_agent,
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
    print("CHẠY RIÊNG TECHNIQUE MAPPER AGENT")
    print("=" * 78)
    print(f"Tệp đầu vào : {alerts_path}")
    print(f"Log mẫu     : dòng {line_number}")

    mapper_agent._print_mapping_comparison(
        event_before=normalized_event,
        event_after=mapped_event,
    )


if __name__ == "__main__":
    main()
