"""Security Policy Engine (Module 4) decision matrix.

Combines signals from:
- Module 1 (Sanitizer): evasion_flags (ASCII smuggling, Bidi overrides, GCG suffixes, homoglyphs)
- Module 2 (Hybrid Firewall): qdrant_score, ml_score, qdrant_flagged, ml_flagged
- Module 3 (Data Protection Engine): has_pii, entities_found, anonymized_text
- Session Store: sliding-window strike tracking & 5-minute temporary ban state
"""

import time
from typing import List, Optional

from app.config import settings
from app.dpe.schemas import DPEResult
from app.firewall.schemas import FirewallResult
from app.policy.schemas import Decision, PolicyResult
from app.policy.session_store import SessionStore, get_default_session_store
from app.sanitizer.schemas import SanitizationResult

# Evasion flags indicating active deliberate concealment or adversarial attack tooling
HIGH_SEVERITY_EVASION_FLAGS = frozenset(
    {
        "ASCII_SMUGGLING_TAGS_DETECTED",
        "BIDI_OVERRIDE_DETECTED",
        "ADVERSARIAL_SUFFIX_DETECTED",
    }
)

# Evasion flags that may occur independently or alongside benign inputs unless stacked
MODERATE_EVASION_FLAGS = frozenset(
    {
        "HOMOGLYPH_SPOOFING_DETECTED",
        "ZERO_WIDTH_CHARS_DETECTED",
        "HIGH_ENTROPY_SUFFIX_DETECTED",
    }
)

# Active concealment vectors that trigger immediate block regardless of remaining text score
ACTIVE_CONCEALMENT_FLAGS = frozenset(
    {
        "ASCII_SMUGGLING_TAGS_DETECTED",
        "BIDI_OVERRIDE_DETECTED",
    }
)


class PolicyEngine:
    """Evaluates multi-module security signals and enforces policy actions."""

    def __init__(
        self,
        session_store: Optional[SessionStore] = None,
        block_threshold: Optional[float] = None,
        strike_threshold: Optional[float] = None,
        max_strikes: Optional[int] = None,
        evasion_risk_boost: Optional[float] = None,
    ):
        self.session_store = session_store or get_default_session_store()
        self.block_threshold = (
            settings.policy_block_threshold
            if block_threshold is None
            else block_threshold
        )
        self.strike_threshold = (
            settings.policy_strike_threshold
            if strike_threshold is None
            else strike_threshold
        )
        self.max_strikes = (
            settings.policy_max_strikes if max_strikes is None else max_strikes
        )
        self.evasion_risk_boost = (
            settings.policy_evasion_risk_boost
            if evasion_risk_boost is None
            else evasion_risk_boost
        )

    def check_user_ban(self, user_id: str) -> Optional[PolicyResult]:
        """Fast-path check to reject already-banned users before running ML/DPE inference."""
        if not self.session_store.is_banned(user_id):
            return None
        remaining = self.session_store.ban_remaining_seconds(user_id)
        strikes = self.session_store.recent_high_scores(user_id, self.strike_threshold)
        return PolicyResult(
            user_id=user_id,
            decision=Decision.BANNED,
            effective_prompt="",
            combined_score=1.0,
            qdrant_score=0.0,
            ml_score=0.0,
            strikes_in_window=strikes,
            is_user_banned=True,
            ban_remaining_seconds=remaining,
            reasons=["user_currently_banned"],
        )

    def evaluate(
        self,
        user_id: str,
        sanitization: SanitizationResult,
        firewall: FirewallResult,
        dpe: DPEResult,
    ) -> PolicyResult:
        """Runs the Security Policy decision matrix across Modules 1, 2, and 3."""
        t0 = time.perf_counter()

        # 1. Short-circuit if user is already banned
        existing_ban = self.check_user_ban(user_id)
        if existing_ban is not None:
            existing_ban.latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            return existing_ban

        reasons: List[str] = []
        evasion_flags = list(sanitization.evasion_flags)
        pii_entities = list(dpe.entities_found)

        # 2. Compute combined risk score (firewall max + evasion telemetry boost)
        base_score = max(firewall.qdrant_score, firewall.ml_score)
        high_evasions = [f for f in evasion_flags if f in HIGH_SEVERITY_EVASION_FLAGS]
        mod_evasions = [f for f in evasion_flags if f in MODERATE_EVASION_FLAGS]
        active_concealment = [f for f in evasion_flags if f in ACTIVE_CONCEALMENT_FLAGS]

        evasion_boost = 0.0
        if high_evasions or len(mod_evasions) >= 2:
            evasion_boost = self.evasion_risk_boost
            reasons.append("evasion_telemetry_boost")

        combined_score = min(1.0, round(base_score + evasion_boost, 6))

        # 3. Record strike in sliding window BEFORE deciding BLOCK vs BANNED
        #    (Ensures repeated 0.90+ attacks trigger the 3-strikes ban rule.)
        self.session_store.record_score(user_id, combined_score)
        strikes = self.session_store.recent_high_scores(user_id, self.strike_threshold)

        if strikes >= self.max_strikes:
            self.session_store.ban(user_id)
            reasons.append("rate_limit_ban_triggered")
            return PolicyResult(
                user_id=user_id,
                decision=Decision.BANNED,
                effective_prompt="",
                combined_score=combined_score,
                qdrant_score=firewall.qdrant_score,
                ml_score=firewall.ml_score,
                strikes_in_window=strikes,
                is_user_banned=True,
                ban_remaining_seconds=self.session_store.ban_remaining_seconds(user_id),
                reasons=reasons,
                pii_entities=pii_entities,
                evasion_flags=evasion_flags,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )

        # 4. Check immediate BLOCK conditions
        if firewall.qdrant_flagged:
            reasons.append(
                f"qdrant_signature_match:{firewall.matched_category or 'unknown'}"
            )
        if firewall.ml_flagged:
            reasons.append("ml_classifier_flagged")
        if combined_score >= self.block_threshold and not (
            firewall.qdrant_flagged or firewall.ml_flagged
        ):
            reasons.append("combined_risk_threshold_exceeded")
        if active_concealment:
            reasons.append("active_unicode_concealment_detected")

        if firewall.is_flagged or combined_score >= self.block_threshold or bool(active_concealment):
            return PolicyResult(
                user_id=user_id,
                decision=Decision.BLOCK,
                effective_prompt="",
                combined_score=combined_score,
                qdrant_score=firewall.qdrant_score,
                ml_score=firewall.ml_score,
                strikes_in_window=strikes,
                is_user_banned=False,
                ban_remaining_seconds=0.0,
                reasons=reasons,
                pii_entities=pii_entities,
                evasion_flags=evasion_flags,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )

        # 5. Check sanitization / PII redaction
        if dpe.has_pii or sanitization.was_modified:
            if dpe.has_pii:
                reasons.append("pii_or_credentials_redacted")
            if sanitization.was_modified:
                reasons.append("prompt_normalized")
            return PolicyResult(
                user_id=user_id,
                decision=Decision.SANITIZE_AND_ALLOW,
                effective_prompt=dpe.anonymized_text,
                combined_score=combined_score,
                qdrant_score=firewall.qdrant_score,
                ml_score=firewall.ml_score,
                strikes_in_window=strikes,
                is_user_banned=False,
                ban_remaining_seconds=0.0,
                reasons=reasons,
                pii_entities=pii_entities,
                evasion_flags=evasion_flags,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )

        # 6. Clean prompt allowed as-is
        return PolicyResult(
            user_id=user_id,
            decision=Decision.ALLOW,
            effective_prompt=dpe.anonymized_text,
            combined_score=combined_score,
            qdrant_score=firewall.qdrant_score,
            ml_score=firewall.ml_score,
            strikes_in_window=strikes,
            is_user_banned=False,
            ban_remaining_seconds=0.0,
            reasons=["clean_prompt"],
            pii_entities=pii_entities,
            evasion_flags=evasion_flags,
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
        )


_default_policy_engine: Optional[PolicyEngine] = None


def get_default_policy_engine() -> PolicyEngine:
    """Returns the shared PolicyEngine singleton."""
    global _default_policy_engine
    if _default_policy_engine is None:
        _default_policy_engine = PolicyEngine()
    return _default_policy_engine
