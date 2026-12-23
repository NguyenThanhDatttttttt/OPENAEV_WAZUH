import json
from pathlib import Path
from typing import Any


class ParserAgent:
    """Đọc và phân tích Wazuh alerts ở định dạng JSON Lines."""

    def __init__(
        self,
        error_log_path: str | Path = "logs/parser_errors.log",
    ) -> None:
        self.error_log_path = Path(error_log_path)

    def load_logs(
        self,
        filepath: str | Path,
        show_sample: bool = True,
    ) -> list[dict[str, Any]]:
        """
        Đọc tệp alerts.json của Wazuh.

        show_sample=True:
        In log hợp lệ đầu tiên trước và sau khi qua ParserAgent.
        """
        alerts_path = Path(filepath)
        alerts: list[dict[str, Any]] = []

        # Chỉ in một log mẫu.
        sample_printed = False

        with alerts_path.open(
            "r",
            encoding="utf-8",
        ) as alert_file:

            for line_number, line in enumerate(
                alert_file,
                start=1,
            ):
                raw_line = line.strip()

                # Bỏ qua dòng trống.
                if not raw_line:
                    continue

                try:
                    # Chuyển chuỗi JSON thành dictionary Python.
                    alert = json.loads(raw_line)

                except json.JSONDecodeError as error:
                    self._log_error(
                        alerts_path,
                        line_number,
                        str(error),
                    )
                    continue

                # Chỉ chấp nhận JSON Object.
                if not isinstance(alert, dict):
                    self._log_error(
                        alerts_path,
                        line_number,
                        (
                            "Expected JSON object, got "
                            f"{type(alert).__name__}"
                        ),
                    )
                    continue

                # In log hợp lệ đầu tiên để so sánh.
                if show_sample and not sample_printed:
                    self._print_comparison(
                        raw_line=raw_line,
                        parsed_alert=alert,
                        line_number=line_number,
                    )
                    sample_printed = True

                alerts.append(alert)

        print("\n" + "=" * 70)
        print("KẾT QUẢ PARSER AGENT")
        print("=" * 70)
        print(f"Tệp đầu vào       : {alerts_path}")
        print(f"Số log hợp lệ     : {len(alerts)}")
        print(f"Tệp ghi lỗi       : {self.error_log_path}")
        print("=" * 70)

        return alerts

    def _print_comparison(
        self,
        raw_line: str,
        parsed_alert: dict[str, Any],
        line_number: int,
    ) -> None:
        """In một log trước và sau khi qua ParserAgent."""

        print("\n" + "=" * 70)
        print(f"LOG MẪU Ở DÒNG {line_number}")
        print("=" * 70)

        print("\n[1] TRƯỚC KHI QUA PARSER AGENT")
        print("Kiểu dữ liệu: chuỗi JSON thô")
        print("-" * 70)
        print(raw_line)

        print("\n[2] SAU KHI QUA PARSER AGENT")
        print("Kiểu dữ liệu: dictionary Python")
        print("-" * 70)

        # Hiển thị JSON đẹp, dễ đọc.
        print(
            json.dumps(
                parsed_alert,
                indent=4,
                ensure_ascii=False,
            )
        )

        print("=" * 70)

    def _log_error(
        self,
        filepath: Path,
        line_number: int,
        message: str,
    ) -> None:
        """Ghi thông tin dòng JSON lỗi."""

        self.error_log_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        with self.error_log_path.open(
            "a",
            encoding="utf-8",
        ) as error_file:
            error_file.write(
                f"{filepath}:{line_number}: {message}\n"
            )


if __name__ == "__main__":
    # Thư mục gốc AI-Security-Agent
    project_root = Path(__file__).resolve().parent.parent

    # Đường dẫn tuyệt đối tới file log Wazuh
    alerts_path = (
        project_root
        / "logs"
        / "alerts.json"
    )

    error_log_path = (
        project_root
        / "logs"
        / "parser_errors.log"
    )

    print("=" * 70)
    print("CHẠY RIÊNG PARSER AGENT")
    print("=" * 70)
    print(f"Tệp đầu vào: {alerts_path}")

    parser_agent = ParserAgent(
        error_log_path=error_log_path,
    )

    parsed_logs = parser_agent.load_logs(
        filepath=alerts_path,
        show_sample=True,
    )