from __future__ import annotations

import argparse
import json
import logging

from pathlib import Path, PureWindowsPath
from typing import Any


# ==========================================================
# TYPE DEFINITIONS
# ==========================================================

FieldMap = dict[str, Any]

NormalizedValue = (
    str
    | int
    | bool
    | list[str]
    | None
)

NormalizedAlert = dict[
    str,
    NormalizedValue
]


logger = logging.getLogger(__name__)


# ==========================================================
# NORMALIZER AGENT
# ==========================================================

class NormalizerAgent:

    """
    Normalize raw Wazuh alerts into a stable structure
    used by CorrelationAgent and downstream agents.

    Responsibilities:
    - Normalize common Wazuh fields.
    - Extract process and parent-process information.
    - Extract user / logon / session information.
    - Extract file / registry / network information.
    - Keep MITRE IDs separate from technique names.
    - Generate lightweight correlation helper fields.
    """

    # ======================================================
    # MAIN NORMALIZATION
    # ======================================================

    def normalize(
        self,
        alert: dict[str, Any],
        show_comparison: bool = False
    ) -> NormalizedAlert:

        # --------------------------------------------------
        # TOP LEVEL OBJECTS
        # --------------------------------------------------

        rule = self._get_dict(
            alert,
            "rule"
        )

        agent = self._get_dict(
            alert,
            "agent"
        )

        data = self._get_dict(
            alert,
            "data"
        )

        decoder = self._get_dict(
            alert,
            "decoder"
        )

        # --------------------------------------------------
        # WINDOWS OBJECTS
        # --------------------------------------------------

        win = self._get_dict(
            data,
            "win"
        )

        win_system = self._get_dict(
            win,
            "system"
        )

        win_eventdata = self._get_dict(
            win,
            "eventdata"
        )

        # --------------------------------------------------
        # PROCESS IMAGE
        # --------------------------------------------------

        process_image = self._first_string(

            self._get_string(
                win_eventdata,
                "image"
            ),

            self._get_string(
                win_eventdata,
                "newProcessName"
            ),

            self._get_string(
                win_eventdata,
                "processName"
            ),
        )

        parent_image = self._first_string(

            self._get_string(
                win_eventdata,
                "parentImage"
            ),

            self._get_string(
                win_eventdata,
                "parentProcessName"
            ),
        )

        # --------------------------------------------------
        # USER
        # --------------------------------------------------

        username = self._extract_username(
            alert,
            data,
            win_eventdata
        )

        # --------------------------------------------------
        # COMMAND
        # --------------------------------------------------

        command_line = self._get_string(
            win_eventdata,
            "commandLine"
        )

        # --------------------------------------------------
        # SESSION
        # --------------------------------------------------

        session_id = self._first_string(

            self._get_string(
                win_eventdata,
                "terminalSessionId"
            ),

            self._get_string(
                win_eventdata,
                "sessionId"
            ),
        )

        # --------------------------------------------------
        # NORMALIZED RESULT
        # --------------------------------------------------

        normalized_alert: NormalizedAlert = {

            # ==================================================
            # BASIC ALERT INFORMATION
            # ==================================================

            "timestamp":
                self._get_string(
                    alert,
                    "timestamp"
                ),

            "alert_id":
                self._get_string(
                    alert,
                    "id"
                ),

            "rule_id":
                self._get_string(
                    rule,
                    "id"
                ),

            "rule_level":
                self._get_int(
                    rule,
                    "level"
                ),

            "description":
                self._get_string(
                    rule,
                    "description"
                ),

            # ==================================================
            # MITRE ATT&CK
            # ==================================================

            # Ví dụ:
            # ["T1059.001"]
            "mitre_ids":
                self._get_mitre_ids(
                    rule
                ),

            # Giữ alias này để tương thích CorrelationAgent
            # nhưng KHÔNG ghép "T1059.001: PowerShell"
            "mitre_techniques":
                self._get_mitre_ids(
                    rule
                ),

            # Ví dụ:
            # ["PowerShell"]
            "mitre_technique_names":
                self._get_mitre_technique_names(
                    rule
                ),

            "mitre_tactics":
                self._get_mitre_tactics(
                    rule
                ),

            # ==================================================
            # HOST / AGENT
            # ==================================================

            "agent_id":
                self._get_string(
                    agent,
                    "id"
                ),

            "agent_name":
                self._get_string(
                    agent,
                    "name"
                ),

            "agent_ip":
                self._get_string(
                    agent,
                    "ip"
                ),

            "hostname":
                self._first_string(

                    self._get_string(
                        win_system,
                        "computer"
                    ),

                    self._get_string(
                        agent,
                        "name"
                    ),
                ),

            # ==================================================
            # WINDOWS EVENT METADATA
            # ==================================================

            "event_id":
                self._first_string(

                    self._get_string(
                        win_system,
                        "eventID"
                    ),

                    self._get_string(
                        win_system,
                        "eventId"
                    ),
                ),

            "event_record_id":
                self._first_string(

                    self._get_string(
                        win_system,
                        "eventRecordID"
                    ),

                    self._get_string(
                        win_system,
                        "eventRecordId"
                    ),
                ),

            "event_source":
                self._first_string(

                    self._get_string(
                        win_system,
                        "providerName"
                    ),

                    self._get_string(
                        win_system,
                        "eventSourceName"
                    ),

                    self._get_string(
                        decoder,
                        "name"
                    ),

                    self._get_string(
                        alert,
                        "location"
                    ),
                ),

            # ==================================================
            # USER INFORMATION
            # ==================================================

            "username":
                username,

            "is_generic_user":
                self._is_generic_username(
                    username
                ),

            "target_username":
                self._qualified_username(

                    self._get_string(
                        win_eventdata,
                        "targetDomainName"
                    ),

                    self._get_string(
                        win_eventdata,
                        "targetUserName"
                    ),
                ),

            "subject_username":
                self._qualified_username(

                    self._get_string(
                        win_eventdata,
                        "subjectDomainName"
                    ),

                    self._get_string(
                        win_eventdata,
                        "subjectUserName"
                    ),
                ),

            "logon_id":
                self._first_string(

                    self._get_string(
                        win_eventdata,
                        "logonId"
                    ),

                    self._get_string(
                        win_eventdata,
                        "targetLogonId"
                    ),

                    self._get_string(
                        win_eventdata,
                        "subjectLogonId"
                    ),
                ),

            "logon_type":
                self._get_string(
                    win_eventdata,
                    "logonType"
                ),

            "session_id":
                session_id,

            # Giữ field cũ nếu code khác đang dùng
            "terminal_session_id":
                session_id,

            # ==================================================
            # PROCESS INFORMATION
            # ==================================================

            "process_name":
                self._process_name(
                    process_image
                ),

            "process_image":
                process_image,

            "process_id":
                self._first_string(

                    self._get_string(
                        win_eventdata,
                        "processId"
                    ),

                    self._get_string(
                        win_eventdata,
                        "newProcessId"
                    ),
                ),

            "process_guid":
                self._first_string(

                    self._get_string(
                        win_eventdata,
                        "processGuid"
                    ),

                    self._get_string(
                        win_eventdata,
                        "processGUID"
                    ),
                ),

            "command_line":
                command_line,

            "command_signature":
                self._command_signature(
                    command_line
                ),

            # ==================================================
            # PARENT PROCESS
            # ==================================================

            "parent_process_name":
                self._process_name(
                    parent_image
                ),

            "parent_image":
                parent_image,

            "parent_process_id":
                self._get_string(
                    win_eventdata,
                    "parentProcessId"
                ),

            "parent_process_guid":
                self._first_string(

                    self._get_string(
                        win_eventdata,
                        "parentProcessGuid"
                    ),

                    self._get_string(
                        win_eventdata,
                        "parentProcessGUID"
                    ),
                ),

            "parent_command_line":
                self._get_string(
                    win_eventdata,
                    "parentCommandLine"
                ),

            # ==================================================
            # EXECUTION CONTEXT
            # ==================================================

            "current_directory":
                self._get_string(
                    win_eventdata,
                    "currentDirectory"
                ),

            "integrity_level":
                self._get_string(
                    win_eventdata,
                    "integrityLevel"
                ),

            "hashes":
                self._get_string(
                    win_eventdata,
                    "hashes"
                ),

            # ==================================================
            # REGISTRY / FILE
            # ==================================================

            "target_object":
                self._first_string(

                    self._get_string(
                        win_eventdata,
                        "targetObject"
                    ),

                    self._get_string(
                        win_eventdata,
                        "objectName"
                    ),
                ),

            "event_type":
                self._get_string(
                    win_eventdata,
                    "eventType"
                ),

            "details":
                self._get_string(
                    win_eventdata,
                    "details"
                ),

            "target_filename":
                self._first_string(

                    self._get_string(
                        win_eventdata,
                        "targetFilename"
                    ),

                    self._get_string(
                        win_eventdata,
                        "fileName"
                    ),
                ),

            # ==================================================
            # NETWORK
            # ==================================================

            "source_ip":
                self._extract_source_ip(
                    alert,
                    data,
                    win_eventdata
                ),

            "destination_ip":
                self._extract_destination_ip(
                    alert,
                    data,
                    win_eventdata
                ),

            "source_port":
                self._first_string(

                    self._get_string(
                        win_eventdata,
                        "sourcePort"
                    ),

                    self._get_string(
                        win_eventdata,
                        "srcPort"
                    ),
                ),

            "destination_port":
                self._first_string(

                    self._get_string(
                        win_eventdata,
                        "destinationPort"
                    ),

                    self._get_string(
                        win_eventdata,
                        "destPort"
                    ),
                ),

            # ==================================================
            # ORIGINAL WAZUH CONTEXT
            # ==================================================

            "location":
                self._get_string(
                    alert,
                    "location"
                ),

            "full_log":
                self._get_string(
                    alert,
                    "full_log"
                ),
        }

        logger.info(
            (
                "Normalized alert "
                "rule=%s host=%s "
                "process=%s pid=%s "
                "parent=%s "
                "mitre=%s"
            ),
            normalized_alert.get(
                "rule_id"
            ),
            normalized_alert.get(
                "hostname"
            ),
            normalized_alert.get(
                "process_name"
            ),
            normalized_alert.get(
                "process_id"
            ),
            normalized_alert.get(
                "parent_process_name"
            ),
            normalized_alert.get(
                "mitre_ids"
            ),
        )

        if show_comparison:
            self._print_comparison(
                raw_alert=alert,
                normalized_alert=normalized_alert,
            )

        return normalized_alert


    # ======================================================
    # NORMALIZE MANY
    # ======================================================

    def normalize_many(
        self,
        alerts: list[dict[str, Any]],
        show_sample: bool = True
    ) -> list[NormalizedAlert]:

        return [
            self.normalize(
                alert,
                show_comparison=(
                    show_sample
                    and index == 0
                ),
            )
            for index, alert in enumerate(alerts)
        ]


    # ======================================================
    # TERMINAL COMPARISON
    # ======================================================

    def _print_comparison(
        self,
        raw_alert: dict[str, Any],
        normalized_alert: NormalizedAlert,
    ) -> None:

        """In một log mẫu trước và sau khi chuẩn hóa."""

        # Chỉ ẩn các trường rỗng ở phần hiển thị để terminal
        # dễ đọc. Kết quả trả về vẫn giữ nguyên đầy đủ trường.
        visible_normalized = {
            key: value
            for key, value in normalized_alert.items()
            if value not in (
                None,
                "",
                [],
            )
        }

        hidden_field_count = (
            len(normalized_alert)
            - len(visible_normalized)
        )

        print("\n" + "=" * 78)
        print("LOG TRƯỚC VÀ SAU KHI QUA NORMALIZER AGENT")
        print("=" * 78)

        print("\n[1] TRƯỚC KHI CHUẨN HÓA")
        print("Dạng dữ liệu: dictionary lồng nhau từ ParserAgent")
        print("-" * 78)
        print(
            json.dumps(
                raw_alert,
                indent=4,
                ensure_ascii=False,
                default=str,
            )
        )

        print("\n[2] SAU KHI CHUẨN HÓA")
        print("Dạng dữ liệu: dictionary phẳng với tên trường thống nhất")
        print("-" * 78)
        print(
            json.dumps(
                visible_normalized,
                indent=4,
                ensure_ascii=False,
                default=str,
            )
        )

        if hidden_field_count:
            print(
                "\nĐã ẩn "
                f"{hidden_field_count} trường rỗng "
                "khỏi phần hiển thị."
            )

        print("=" * 78)


    # ======================================================
    # USER EXTRACTION
    # ======================================================

    def _extract_username(
        self,
        alert: FieldMap,
        data: FieldMap,
        win_eventdata: FieldMap
    ) -> str | None:

        return self._first_string(

            self._get_string(
                win_eventdata,
                "user"
            ),

            self._qualified_username(

                self._get_string(
                    win_eventdata,
                    "targetDomainName"
                ),

                self._get_string(
                    win_eventdata,
                    "targetUserName"
                ),
            ),

            self._qualified_username(

                self._get_string(
                    win_eventdata,
                    "subjectDomainName"
                ),

                self._get_string(
                    win_eventdata,
                    "subjectUserName"
                ),
            ),

            self._get_string(
                win_eventdata,
                "accountName"
            ),

            self._get_string(
                data,
                "user"
            ),

            self._get_string(
                data,
                "srcuser"
            ),

            self._get_string(
                data,
                "dstuser"
            ),

            self._get_string(
                alert,
                "user"
            ),
        )


    # ======================================================
    # NETWORK EXTRACTION
    # ======================================================

    def _extract_source_ip(
        self,
        alert: FieldMap,
        data: FieldMap,
        win_eventdata: FieldMap
    ) -> str | None:

        return self._first_string(

            self._get_string(
                alert,
                "srcip"
            ),

            self._get_string(
                alert,
                "src_ip"
            ),

            self._get_string(
                alert,
                "source_ip"
            ),

            self._get_string(
                data,
                "srcip"
            ),

            self._get_string(
                data,
                "src_ip"
            ),

            self._get_string(
                data,
                "source_ip"
            ),

            self._get_string(
                win_eventdata,
                "sourceIp"
            ),

            self._get_string(
                win_eventdata,
                "sourceIpAddress"
            ),

            self._get_string(
                win_eventdata,
                "ipAddress"
            ),

            self._get_string(
                win_eventdata,
                "srcIp"
            ),
        )


    def _extract_destination_ip(
        self,
        alert: FieldMap,
        data: FieldMap,
        win_eventdata: FieldMap
    ) -> str | None:

        return self._first_string(

            self._get_string(
                alert,
                "dstip"
            ),

            self._get_string(
                alert,
                "dst_ip"
            ),

            self._get_string(
                alert,
                "destination_ip"
            ),

            self._get_string(
                data,
                "dstip"
            ),

            self._get_string(
                data,
                "dst_ip"
            ),

            self._get_string(
                data,
                "destination_ip"
            ),

            self._get_string(
                win_eventdata,
                "destinationIp"
            ),

            self._get_string(
                win_eventdata,
                "destinationIpAddress"
            ),

            self._get_string(
                win_eventdata,
                "destIp"
            ),
        )


    # ======================================================
    # MITRE
    # ======================================================

    def _get_mitre_ids(
        self,
        rule: FieldMap
    ) -> list[str]:

        mitre = self._get_dict(
            rule,
            "mitre"
        )

        values = self._get_string_list(
            mitre,
            "id"
        )

        # Chỉ giữ ATT&CK ID hợp lệ dạng Txxxx...
        return [
            value.strip()
            for value in values
            if value.strip().upper().startswith("T")
        ]


    def _get_mitre_technique_names(
        self,
        rule: FieldMap
    ) -> list[str]:

        mitre = self._get_dict(
            rule,
            "mitre"
        )

        return self._get_string_list(
            mitre,
            "technique"
        )


    def _get_mitre_tactics(
        self,
        rule: FieldMap
    ) -> list[str]:

        mitre = self._get_dict(
            rule,
            "mitre"
        )

        return self._get_string_list(
            mitre,
            "tactic"
        )


    # ======================================================
    # CORRELATION HELPERS
    # ======================================================

    def _is_generic_username(
        self,
        username: str | None
    ) -> bool:

        if not username:
            return False

        normalized = (
            username
            .replace("\\\\", "\\")
            .strip()
            .lower()
        )

        generic_accounts = {
            "system",
            "nt authority\\system",
            "nt authority\\local service",
            "nt authority\\network service",
            "local service",
            "network service",
        }

        return (
            normalized
            in generic_accounts
        )


    def _command_signature(
        self,
        command_line: str | None
    ) -> str | None:

        """
        Tạo signature đơn giản cho command.

        Ví dụ:

        powershell.exe -ExecutionPolicy Bypass -File test.ps1

        ->

        powershell.exe -executionpolicy bypass -file
        """

        if not command_line:
            return None

        text = (
            command_line
            .replace('"', "")
            .replace("'", "")
            .strip()
            .lower()
        )

        parts = text.split()

        if not parts:
            return None

        return " ".join(
            parts[:4]
        )


    # ======================================================
    # GENERIC HELPERS
    # ======================================================

    def _get_dict(
        self,
        data: FieldMap,
        *path: str
    ) -> FieldMap:

        value: Any = data

        for key in path:

            if not isinstance(
                value,
                dict
            ):
                return {}

            value = value.get(
                key
            )

        if isinstance(
            value,
            dict
        ):
            return value

        return {}


    def _get_string(
        self,
        data: FieldMap,
        key: str
    ) -> str | None:

        value = data.get(
            key
        )

        if value is None:
            return None

        if isinstance(
            value,
            (
                bool,
                dict,
                list
            )
        ):
            return None

        text = str(
            value
        ).strip()

        if text in {
            "",
            "-",
            "None",
            "null",
            "NULL",
        }:
            return None

        return text


    def _get_int(
        self,
        data: FieldMap,
        key: str
    ) -> int | None:

        value = data.get(
            key
        )

        if isinstance(
            value,
            bool
        ):
            return None

        if isinstance(
            value,
            int
        ):
            return value

        if isinstance(
            value,
            str
        ):

            try:
                return int(
                    value.strip()
                )

            except ValueError:
                return None

        return None


    def _get_string_list(
        self,
        data: FieldMap,
        key: str
    ) -> list[str]:

        value = data.get(
            key
        )

        if value is None:
            return []

        if isinstance(
            value,
            list
        ):

            result: list[str] = []

            for item in value:

                if item is None:
                    continue

                if isinstance(
                    item,
                    (
                        bool,
                        dict,
                        list
                    )
                ):
                    continue

                text = str(
                    item
                ).strip()

                if text:
                    result.append(
                        text
                    )

            return self._unique_strings(
                result
            )

        if isinstance(
            value,
            (
                bool,
                dict
            )
        ):
            return []

        text = str(
            value
        ).strip()

        if not text:
            return []

        return [
            text
        ]


    def _unique_strings(
        self,
        values: list[str]
    ) -> list[str]:

        seen: set[str] = set()

        result: list[str] = []

        for value in values:

            if value in seen:
                continue

            seen.add(
                value
            )

            result.append(
                value
            )

        return result


    def _first_string(
        self,
        *values: str | None
    ) -> str | None:

        for value in values:

            if value:
                return value

        return None


    def _qualified_username(
        self,
        domain: str | None,
        username: str | None
    ) -> str | None:

        if not username:
            return None

        if domain:
            return (
                f"{domain}\\{username}"
            )

        return username


    def _process_name(
        self,
        process_path: str | None
    ) -> str | None:

        if not process_path:
            return None

        name = PureWindowsPath(
            process_path
        ).name.strip()

        if name:
            return name.lower()

        return (
            process_path
            .strip()
            .lower()
        )


# ==========================================================
# CHẠY RIÊNG NORMALIZER AGENT
# ==========================================================

def _resolve_alerts_path(
    supplied_path: str | None,
) -> Path:

    """Tìm alerts.json khi chạy từ thư mục gốc hoặc agents."""

    project_root = Path(__file__).resolve().parent.parent

    if supplied_path:
        requested_path = Path(supplied_path)

        candidates = [
            requested_path,
            Path.cwd() / requested_path,
            project_root / requested_path,
            project_root / "logs" / requested_path.name,
        ]
    else:
        candidates = [
            project_root / "logs" / "alerts.json",
            Path.cwd() / "logs" / "alerts.json",
            Path.cwd().parent / "logs" / "alerts.json",
        ]

    for candidate in candidates:
        resolved_candidate = candidate.resolve()

        if resolved_candidate.is_file():
            return resolved_candidate

    searched_paths = "\n".join(
        f"  - {candidate.resolve()}"
        for candidate in candidates
    )

    raise FileNotFoundError(
        "Không tìm thấy tệp alerts.json. Đã kiểm tra:\n"
        f"{searched_paths}"
    )


def _load_first_alert(
    alerts_path: Path,
) -> tuple[dict[str, Any], int]:

    """Lấy JSON Object hợp lệ đầu tiên trong tệp JSON Lines."""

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
                alert = json.loads(raw_line)
            except json.JSONDecodeError:
                continue

            if isinstance(alert, dict):
                return alert, line_number

    raise ValueError(
        "Không tìm thấy JSON Object hợp lệ "
        f"trong tệp {alerts_path}"
    )


def main() -> None:

    argument_parser = argparse.ArgumentParser(
        description=(
            "Chạy riêng NormalizerAgent và hiển thị một log "
            "trước/sau khi chuẩn hóa."
        )
    )

    argument_parser.add_argument(
        "alerts_file",
        nargs="?",
        help=(
            "Đường dẫn alerts.json. Nếu bỏ trống, chương trình "
            "tự tìm ../logs/alerts.json."
        ),
    )

    arguments = argument_parser.parse_args()

    try:
        alerts_path = _resolve_alerts_path(
            arguments.alerts_file
        )

        raw_alert, line_number = _load_first_alert(
            alerts_path
        )

    except (
        FileNotFoundError,
        OSError,
        ValueError,
    ) as error:
        argument_parser.error(
            str(error)
        )

    print("=" * 78)
    print("CHẠY RIÊNG NORMALIZER AGENT")
    print("=" * 78)
    print(f"Tệp đầu vào : {alerts_path}")
    print(f"Log mẫu     : dòng {line_number}")

    normalizer_agent = NormalizerAgent()

    normalizer_agent.normalize(
        raw_alert,
        show_comparison=True,
    )


if __name__ == "__main__":
    main()