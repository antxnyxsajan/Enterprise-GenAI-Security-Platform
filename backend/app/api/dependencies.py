"""FastAPI dependency providers backed by app.state."""

from fastapi import HTTPException, Request, status

from app.logging.writer import ThreatLogWriter
from app.pipeline import FullSecurityPipeline


def get_pipeline(request: Request) -> FullSecurityPipeline:
    """Retrieves the initialized FullSecurityPipeline from app.state."""
    pipeline = getattr(request.app.state, "pipeline", None)
    if pipeline is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Security pipeline is not initialized.",
        )
    return pipeline


def get_log_writer(request: Request) -> ThreatLogWriter:
    """Retrieves the initialized ThreatLogWriter from app.state."""
    writer = getattr(request.app.state, "log_writer", None)
    if writer is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Threat log writer is not initialized.",
        )
    return writer
