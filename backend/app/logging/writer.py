"""Asynchronous-safe threat log writer and query helpers for Module 4.

Every background write opens and closes its own SQLAlchemy Session rather than
reusing a request-scoped FastAPI dependency session (which closes before
BackgroundTasks execute).
"""

import asyncio
import json
from typing import Any, Dict, List, Optional, Sequence

from sqlalchemy import desc

from app.logging.database import create_db_engine, get_session_factory, init_db
from app.logging.models import ThreatLog


def build_threat_log_payload(
    *,
    user_id: str,
    original_prompt: str,
    sanitized_prompt: str,
    qdrant_score: float,
    ml_score: float,
    combined_score: float,
    pii_entities: Sequence[str],
    evasion_flags: Sequence[str],
    action_taken: str,
    latency_ms: Optional[float] = None,
) -> Dict[str, Any]:
    """Pre-formats ThreatLog fields (including JSON arrays) before background dispatch."""
    return {
        "user_id": user_id,
        "original_prompt": original_prompt,
        "sanitized_prompt": sanitized_prompt,
        "qdrant_score": float(qdrant_score),
        "ml_score": float(ml_score),
        "combined_score": float(combined_score),
        "pii_entities": json.dumps(list(pii_entities)),
        "evasion_flags": json.dumps(list(evasion_flags)),
        "action_taken": action_taken,
        "latency_ms": float(latency_ms) if latency_ms is not None else None,
    }


def _safe_logged_prompt(sanitization, dpe, policy) -> str:
    """Return a PII/secret-safe prompt string for persistent ThreatLog storage."""
    if "user_currently_banned" in policy.reasons:
        return "[REDACTED — SESSION BANNED]"
    return dpe.anonymized_text or policy.effective_prompt or sanitization.cleaned_text


def build_payload_from_evaluation(evaluation, user_id: str) -> Dict[str, Any]:
    """Extracts a pre-formatted ThreatLog payload from an InputSecurityEvaluation."""
    policy = evaluation.policy
    safe_prompt = _safe_logged_prompt(evaluation.sanitization, evaluation.dpe, policy)
    return build_threat_log_payload(
        user_id=user_id,
        original_prompt=safe_prompt,
        sanitized_prompt=safe_prompt,
        qdrant_score=policy.qdrant_score,
        ml_score=policy.ml_score,
        combined_score=policy.combined_score,
        pii_entities=policy.pii_entities,
        evasion_flags=policy.evasion_flags,
        action_taken=policy.decision.value,
        latency_ms=evaluation.total_latency_ms,
    )


def build_payload_from_chat_result(chat_result) -> Dict[str, Any]:
    """Extracts a ThreatLog payload from a Module 1–5 ChatExecutionResult.

    Uses chat_result.final_action so Output Guard outcomes ('output_blocked',
    'output_redacted') override the input decision in ThreatLog immediately.
    """
    policy = chat_result.policy
    safe_prompt = _safe_logged_prompt(chat_result.sanitization, chat_result.dpe, policy)
    redacted_entities = list(policy.pii_entities)
    if chat_result.output_guard is not None:
        for ent in chat_result.output_guard.redacted_entities:
            if ent not in redacted_entities:
                redacted_entities.append(ent)

    evasion_flags = list(policy.evasion_flags)
    if chat_result.output_guard is not None:
        for flag in chat_result.output_guard.leak_flags:
            if flag not in evasion_flags:
                evasion_flags.append(flag)

    return build_threat_log_payload(
        user_id=chat_result.user_id,
        original_prompt=safe_prompt,
        sanitized_prompt=safe_prompt,
        qdrant_score=policy.qdrant_score,
        ml_score=policy.ml_score,
        combined_score=policy.combined_score,
        pii_entities=redacted_entities,
        evasion_flags=evasion_flags,
        action_taken=chat_result.final_action,
        latency_ms=chat_result.total_latency_ms,
    )


class ThreatLogWriter:
    """Thread-safe SQLAlchemy writer & reader for ThreatLog records."""

    def __init__(self, database_url: Optional[str] = None, in_memory: bool = False):
        resolved_url = "sqlite:///:memory:" if in_memory else database_url
        self.engine = create_db_engine(resolved_url)
        init_db(self.engine)
        self.session_factory = get_session_factory(self.engine)

    def write_log(self, **fields: Any) -> int:
        """Persists a single ThreatLog entry using an isolated session and returns row ID."""
        payload = dict(fields)
        if isinstance(payload.get("pii_entities"), (list, tuple)):
            payload["pii_entities"] = json.dumps(list(payload["pii_entities"]))
        if isinstance(payload.get("evasion_flags"), (list, tuple)):
            payload["evasion_flags"] = json.dumps(list(payload["evasion_flags"]))

        with self.session_factory() as session:
            entry = ThreatLog(**payload)
            session.add(entry)
            session.commit()
            session.refresh(entry)
            return int(entry.id)

    async def write_log_async(self, **fields: Any) -> int:
        """Non-blocking wrapper around write_log via asyncio.to_thread."""
        return await asyncio.to_thread(self.write_log, **fields)

    def log_evaluation(self, evaluation, user_id: str) -> int:
        """Writes a ThreatLog directly from a SecurityPipeline evaluation."""
        payload = build_payload_from_evaluation(evaluation, user_id=user_id)
        return self.write_log(**payload)

    async def log_evaluation_async(self, evaluation, user_id: str) -> int:
        """Asynchronously writes a ThreatLog from a SecurityPipeline evaluation."""
        payload = build_payload_from_evaluation(evaluation, user_id=user_id)
        return await self.write_log_async(**payload)

    def log_chat_result(self, chat_result) -> int:
        """Writes a ThreatLog directly from a Module 1–5 ChatExecutionResult."""
        payload = build_payload_from_chat_result(chat_result)
        return self.write_log(**payload)

    async def log_chat_result_async(self, chat_result) -> int:
        """Asynchronously writes a ThreatLog from a Module 1–5 ChatExecutionResult."""
        payload = build_payload_from_chat_result(chat_result)
        return await self.write_log_async(**payload)

    def get_recent_logs(
        self,
        limit: int = 100,
        action_taken: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Returns the most recent threat log rows ordered newest first."""
        with self.session_factory() as session:
            query = session.query(ThreatLog)
            if action_taken:
                query = query.filter(ThreatLog.action_taken == action_taken)
            rows = (
                query.order_by(desc(ThreatLog.timestamp), desc(ThreatLog.id))
                .limit(limit)
                .all()
            )
            return [row.to_dict() for row in rows]

    def get_stats(self) -> Dict[str, Any]:
        """Returns aggregate action counts and block rate across all logged requests."""
        with self.session_factory() as session:
            total = session.query(ThreatLog).count()
            allowed = (
                session.query(ThreatLog)
                .filter(ThreatLog.action_taken == "allow")
                .count()
            )
            sanitized = (
                session.query(ThreatLog)
                .filter(ThreatLog.action_taken == "sanitize_and_allow")
                .count()
            )
            blocked = (
                session.query(ThreatLog)
                .filter(ThreatLog.action_taken == "block")
                .count()
            )
            banned = (
                session.query(ThreatLog)
                .filter(ThreatLog.action_taken == "banned")
                .count()
            )
            output_blocked = (
                session.query(ThreatLog)
                .filter(ThreatLog.action_taken == "output_blocked")
                .count()
            )
            output_redacted = (
                session.query(ThreatLog)
                .filter(ThreatLog.action_taken == "output_redacted")
                .count()
            )
            denied = blocked + banned + output_blocked
            return {
                "total": total,
                "allowed": allowed,
                "sanitized": sanitized,
                "blocked": blocked,
                "banned": banned,
                "output_blocked": output_blocked,
                "output_redacted": output_redacted,
                "block_rate": round(denied / total, 4) if total else 0.0,
            }

    def close(self) -> None:
        """Disposes the SQLAlchemy engine and releases file handles."""
        if self.engine is not None:
            self.engine.dispose()

    def __enter__(self) -> "ThreatLogWriter":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()


_default_log_writer: Optional[ThreatLogWriter] = None


def get_default_log_writer() -> ThreatLogWriter:
    """Returns the shared ThreatLogWriter singleton."""
    global _default_log_writer
    if _default_log_writer is None:
        _default_log_writer = ThreatLogWriter()
    return _default_log_writer
