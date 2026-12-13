"""FastAPI application entrypoint for Enterprise GenAI Security Platform.

Run locally (from backend/):
    uvicorn app.main:app --reload
"""

from contextlib import asynccontextmanager
import logging
from typing import Optional

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from app.api import chat_router, logs_router
from app.api.schemas import HealthResponse
from app.config import settings
from app.dpe import DataProtectionEngine
from app.firewall import (
    DEFAULT_SEED_FILE,
    HybridFirewall,
    PromptClassifier,
    PromptEmbedder,
    QdrantSignatureStore,
    seed_store,
)
from app.llm import LLMRouter
from app.logging import ThreatLogWriter
from app.output_guard import OutputGuard
from app.pipeline import FullSecurityPipeline
from app.policy import PolicyEngine, SecurityPipeline, SessionStore

logger = logging.getLogger(__name__)


def _build_default_runtime(preload_models: bool):
    """Instantiates persistent production services, pre-warming models and Qdrant if enabled."""
    embedder = PromptEmbedder()
    classifier = PromptClassifier()
    qdrant_store = QdrantSignatureStore(in_memory=False)
    dpe = DataProtectionEngine()
    policy_engine = PolicyEngine(session_store=SessionStore())
    llm_router = LLMRouter()
    output_guard = OutputGuard(dpe=dpe, system_prompt=llm_router.system_prompt)
    log_writer = ThreatLogWriter()

    if preload_models:
        logger.info("Pre-warming Module 2 & Module 3 models on startup...")
        embedder.load()
        classifier.load()
        dpe.analyzer.load()

        if qdrant_store.count() == 0:
            seeded = seed_store(qdrant_store, embedder, DEFAULT_SEED_FILE)
            logger.info(
                "Qdrant signature store was empty; auto-seeded %d baseline signatures.",
                seeded,
            )

        logger.info(
            "Startup warm-up complete | device=%s | spacy=%s | qdrant_signatures=%d",
            classifier.device,
            dpe.analyzer.loaded_model_name,
            qdrant_store.count(),
        )

    firewall = HybridFirewall(
        embedder=embedder,
        store=qdrant_store,
        classifier=classifier,
    )
    input_pipeline = SecurityPipeline(
        firewall=firewall,
        dpe=dpe,
        policy_engine=policy_engine,
    )
    pipeline = FullSecurityPipeline(
        input_pipeline=input_pipeline,
        llm_router=llm_router,
        output_guard=output_guard,
    )
    return pipeline, log_writer, qdrant_store


def create_app(
    pipeline: Optional[FullSecurityPipeline] = None,
    log_writer: Optional[ThreatLogWriter] = None,
    preload_models: Optional[bool] = None,
) -> FastAPI:
    """Application factory supporting both production lifespan and isolated unit tests."""
    should_preload = (
        settings.preload_models_on_startup if preload_models is None else preload_models
    )

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI):
        managed_qdrant = None
        managed_writer = None

        if pipeline is not None and log_writer is not None:
            app_instance.state.pipeline = pipeline
            app_instance.state.log_writer = log_writer
            app_instance.state.qdrant_store = pipeline.input_pipeline.firewall.store
        else:
            built_pipeline, built_writer, built_store = _build_default_runtime(
                preload_models=should_preload
            )
            app_instance.state.pipeline = built_pipeline
            app_instance.state.log_writer = built_writer
            app_instance.state.qdrant_store = built_store
            managed_qdrant = built_store
            managed_writer = built_writer

        try:
            yield
        finally:
            if managed_qdrant is not None:
                managed_qdrant.close()
            if managed_writer is not None:
                managed_writer.close()

    app_instance = FastAPI(
        title="Enterprise GenAI Security Platform",
        description="Real-time Prompt Firewall, PII Redaction, Policy Engine & Output Guard API",
        version="1.0.0",
        lifespan=lifespan,
    )

    app_instance.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.cors_origins),
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app_instance.include_router(chat_router)
    app_instance.include_router(logs_router)

    @app_instance.get("/api/health", response_model=HealthResponse, tags=["health"])
    def health_endpoint(request: Request) -> HealthResponse:
        active_pipeline: FullSecurityPipeline = request.app.state.pipeline
        firewall = active_pipeline.input_pipeline.firewall
        dpe = active_pipeline.input_pipeline.dpe
        llm = active_pipeline.llm_router

        try:
            sig_count = firewall.store.count()
        except Exception:
            sig_count = 0

        return HealthResponse(
            status="ok",
            device=getattr(firewall.classifier, "device", "cpu"),
            qdrant_signatures=sig_count,
            spacy_model=getattr(dpe.analyzer, "loaded_model_name", None),
            llm_model=llm.model or None,
            llm_stub_mode=llm.stub_mode,
            qdrant_threshold=float(firewall.qdrant_threshold),
            ml_threshold=float(firewall.ml_threshold),
            max_strikes=int(active_pipeline.input_pipeline.policy_engine.max_strikes),
        )

    return app_instance


app = create_app()
