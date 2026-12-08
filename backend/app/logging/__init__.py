"""Threat Logging module (Module 4) for Enterprise GenAI Security Platform."""

from .database import create_db_engine, get_session_factory, init_db
from .models import Base, ThreatLog
from .writer import (
    ThreatLogWriter,
    build_payload_from_chat_result,
    build_payload_from_evaluation,
    build_threat_log_payload,
    get_default_log_writer,
)

__all__ = [
    "Base",
    "ThreatLog",
    "ThreatLogWriter",
    "build_payload_from_chat_result",
    "build_payload_from_evaluation",
    "build_threat_log_payload",
    "create_db_engine",
    "get_default_log_writer",
    "get_session_factory",
    "init_db",
]
