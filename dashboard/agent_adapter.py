"""Compatibility boundary between the Flask dashboard and current agents."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, TypedDict

import httpx
from google.genai import errors as genai_errors

from dashboard.dashboard_chat import DashboardChat


LOGGER = logging.getLogger(__name__)


class DashboardResponse(TypedDict):
    """Stable JSON contract returned by dashboard AI endpoints."""

    success: bool
    answer: str
    summary: str
    data: dict[str, Any]
    sources: list[str]
    error: dict[str, str] | None


@dataclass
class DashboardServiceError(Exception):
    """Safe, categorized error crossing the adapter boundary."""

    category: str
    public_message: str
    status_code: int = 500

    def __str__(self) -> str:
        return self.public_message


def normalize_report(report: dict[str, Any]) -> dict[str, Any]:
    """Return a display-ready copy of either a v1 or v2 report."""
    if not isinstance(report, dict):
        raise DashboardServiceError("response_format", "Báo cáo có định dạng không hợp lệ.")

    normalized = dict(report)
    incident = report.get("incident")
    if not isinstance(incident, dict):
        incident = {}

    for key in (
        "incident_id",
        "start_time",
        "end_time",
        "hostname",
        "username",
        "event_count",
        "severity",
    ):
        if normalized.get(key) is None and incident.get(key) is not None:
            normalized[key] = incident[key]

    risk = report.get("risk")
    risk = dict(risk) if isinstance(risk, dict) else {}
    score = risk.get("score", risk.get("risk_score", 0))
    level = risk.get("level", risk.get("risk_level", normalized.get("severity", "Unknown")))
    factors = risk.get("factors")
    breakdown = risk.get("score_breakdown")
    if not isinstance(breakdown, dict):
        breakdown = {}
        if isinstance(factors, list):
            for factor in factors:
                if not isinstance(factor, dict):
                    continue
                name, value = factor.get("name"), factor.get("score")
                if isinstance(name, str) and isinstance(value, (int, float)) and not isinstance(value, bool):
                    breakdown[name] = value

    risk["score"] = score if isinstance(score, (int, float)) and not isinstance(score, bool) else 0
    risk["level"] = str(level or "Unknown")
    risk["score_breakdown"] = breakdown
    normalized["risk"] = risk
    normalized.setdefault("classification", risk.get("activity_classification") or "Security Event")
    return normalized


class AgentAdapter:
    """Invoke dashboard-facing AI services and normalize their results."""

    def answer_question(self, report: dict[str, Any], question: Any) -> DashboardResponse:
        if not isinstance(question, str) or not question.strip():
            raise DashboardServiceError("invalid_input", "Vui lòng nhập câu hỏi.", 400)
        if len(question.strip()) > DashboardChat.MAX_QUESTION_LENGTH:
            raise DashboardServiceError(
                "invalid_input", "Câu hỏi không được vượt quá 1000 ký tự.", 400
            )

        try:
            answer = DashboardChat().answer(report, question)
        except ValueError as error:
            message = str(error)
            category = "missing_api_key" if "API_KEY" in message else "agent_response"
            public = (
                "Chưa cấu hình GEMINI_API_KEY cho trợ lý."
                if category == "missing_api_key"
                else "Agent trả về dữ liệu không hợp lệ."
            )
            LOGGER.exception("Dashboard chat validation/configuration failure")
            raise DashboardServiceError(category, public, 503) from error
        except genai_errors.APIError as error:
            LOGGER.exception("Gemini API failure in dashboard chat")
            raise DashboardServiceError(
                "model_error", "Dịch vụ AI từ chối hoặc không thể xử lý yêu cầu.", 502
            ) from error
        except (OSError, ConnectionError, TimeoutError, httpx.TransportError) as error:
            LOGGER.exception("Dashboard model connection failure")
            raise DashboardServiceError(
                "model_error", "Không thể kết nối tới dịch vụ AI. Vui lòng thử lại sau.", 502
            ) from error
        except Exception as error:
            LOGGER.exception("Unexpected dashboard agent failure")
            raise DashboardServiceError(
                "agent_error", "Agent không thể xử lý câu hỏi vào lúc này.", 502
            ) from error

        return {
            "success": True,
            "answer": answer,
            "summary": "",
            "data": {"incident_id": normalize_report(report).get("incident_id")},
            "sources": ["incident_report"],
            "error": None,
        }


def error_response(error: DashboardServiceError) -> DashboardResponse:
    """Build the same stable contract for failures without exposing secrets."""
    return {
        "success": False,
        "answer": "",
        "summary": "",
        "data": {},
        "sources": [],
        "error": {"category": error.category, "message": error.public_message},
    }
