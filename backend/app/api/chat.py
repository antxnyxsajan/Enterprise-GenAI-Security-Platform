"""Chat & session management API routes for Module 6."""

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, status

from app.api.dependencies import get_log_writer, get_pipeline
from app.api.schemas import ChatRequest, ChatResponse, UnbanRequest, UnbanResponse
from app.llm import LLMGatewayError
from app.logging.writer import ThreatLogWriter
from app.pipeline import FullSecurityPipeline

router = APIRouter(prefix="/api", tags=["chat"])


@router.post("/chat", response_model=ChatResponse)
async def chat_endpoint(
    payload: ChatRequest,
    background_tasks: BackgroundTasks,
    pipeline: FullSecurityPipeline = Depends(get_pipeline),
    log_writer: ThreatLogWriter = Depends(get_log_writer),
) -> ChatResponse:
    """Evaluates a prompt through Modules 1–5 and logs telemetry asynchronously."""
    try:
        result = await pipeline.execute(
            user_id=payload.user_id,
            raw_prompt=payload.prompt,
            model=payload.model,
            api_key=payload.api_key,
            api_base=payload.api_base,
            stub_mode=payload.stub_mode,
        )
    except LLMGatewayError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=str(exc),
        ) from exc

    background_tasks.add_task(log_writer.log_chat_result, result)

    policy = result.policy
    output_flags = result.output_guard.leak_flags if result.output_guard else []
    combined_flags = list(dict.fromkeys([*policy.evasion_flags, *output_flags]))
    combined_reasons = list(dict.fromkeys([*policy.reasons, *output_flags]))

    pii_entities = list(policy.pii_entities)
    if result.output_guard:
        for ent in result.output_guard.redacted_entities:
            if ent not in pii_entities:
                pii_entities.append(ent)

    return ChatResponse(
        user_id=result.user_id,
        response=result.response_text,
        decision=result.final_action,
        latency_ms=result.total_latency_ms,
        qdrant_score=policy.qdrant_score,
        ml_score=policy.ml_score,
        combined_score=policy.combined_score,
        strikes_in_window=policy.strikes_in_window,
        is_banned=policy.is_user_banned,
        ban_remaining_seconds=policy.ban_remaining_seconds,
        pii_entities=pii_entities,
        evasion_flags=combined_flags,
        matched_category=result.firewall.matched_category,
        model_used=result.llm.model if result.llm else None,
        is_stub=result.llm.is_stub if result.llm else False,
        reasons=combined_reasons,
    )


@router.post("/session/unban", response_model=UnbanResponse)
def unban_session_endpoint(
    payload: UnbanRequest,
    pipeline: FullSecurityPipeline = Depends(get_pipeline),
) -> UnbanResponse:
    """Clears strike history and lifts any active temporary ban for a user_id."""
    session_store = pipeline.input_pipeline.policy_engine.session_store
    session_store.reset_user(payload.user_id)
    return UnbanResponse(user_id=payload.user_id, unbanned=True)
