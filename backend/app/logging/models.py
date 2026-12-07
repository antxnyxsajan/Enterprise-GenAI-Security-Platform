"""SQLAlchemy ORM models for Module 4 Threat Logging."""

from datetime import datetime, timezone
import json
from typing import Any, Dict

from sqlalchemy import Column, DateTime, Float, Integer, String, Text
from sqlalchemy.orm import declarative_base

Base = declarative_base()


class ThreatLog(Base):
    """Persisted security audit record for every evaluated prompt."""

    __tablename__ = "threat_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        index=True,
        nullable=False,
    )
    user_id = Column(String(128), index=True, nullable=False)
    original_prompt = Column(Text, nullable=False)
    sanitized_prompt = Column(Text, nullable=False)
    qdrant_score = Column(Float, nullable=False, default=0.0)
    ml_score = Column(Float, nullable=False, default=0.0)
    combined_score = Column(Float, nullable=False, default=0.0)
    pii_entities = Column(Text, nullable=False, default="[]")
    evasion_flags = Column(Text, nullable=False, default="[]")
    action_taken = Column(String(32), index=True, nullable=False)
    latency_ms = Column(Float, nullable=True)

    def to_dict(self) -> Dict[str, Any]:
        """Serializes the ORM row into a JSON-friendly dictionary."""
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "user_id": self.user_id,
            "original_prompt": self.original_prompt,
            "sanitized_prompt": self.sanitized_prompt,
            "qdrant_score": self.qdrant_score,
            "ml_score": self.ml_score,
            "combined_score": self.combined_score,
            "pii_entities": _safe_json_list(self.pii_entities),
            "evasion_flags": _safe_json_list(self.evasion_flags),
            "action_taken": self.action_taken,
            "latency_ms": self.latency_ms,
        }


def _safe_json_list(raw: str) -> list:
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, list) else [parsed]
    except json.JSONDecodeError:
        return [item.strip() for item in raw.split(",") if item.strip()]
