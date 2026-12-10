"""Read-only telemetry and threat log API routes for Module 6."""

from typing import List, Optional

from fastapi import APIRouter, Depends, Query

from app.api.dependencies import get_log_writer
from app.api.schemas import StatsResponse, ThreatLogEntry
from app.logging.writer import ThreatLogWriter

router = APIRouter(prefix="/api", tags=["telemetry"])


@router.get("/logs", response_model=List[ThreatLogEntry])
def get_logs_endpoint(
    limit: int = Query(default=100, ge=1, le=500),
    action: Optional[str] = Query(default=None),
    log_writer: ThreatLogWriter = Depends(get_log_writer),
) -> List[ThreatLogEntry]:
    """Returns recent ThreatLog rows ordered newest first."""
    rows = log_writer.get_recent_logs(limit=limit, action_taken=action)
    return [ThreatLogEntry(**row) for row in rows]


@router.get("/stats", response_model=StatsResponse)
def get_stats_endpoint(
    log_writer: ThreatLogWriter = Depends(get_log_writer),
) -> StatsResponse:
    """Returns aggregate security action counts and overall block rate."""
    return StatsResponse(**log_writer.get_stats())
