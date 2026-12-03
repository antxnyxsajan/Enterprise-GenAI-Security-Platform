"""Custom credential, secret, and name-context recognizers for Module 3 (DPE).

Microsoft Presidio does not ship built-in recognizers for passwords, passphrases,
or API tokens, and statistical spaCy NER often misses lowercase or non-Western names
in conversational prompts (e.g., "my name is antony").

This module provides:
1. Context-aware password/secret detection (keywords, KV pairs, URI credentials).
2. High-entropy bare password detection (catches pasted passwords without keywords,
   while avoiding false positives on code identifiers, URLs, emails, and paths).
3. Explicit name-introduction fallback ("my name is <Name>") for lowercase names.
4. Direct Presidio EntityRecognizer integration plus standalone offline usage.
"""

from dataclasses import dataclass
import re
from typing import List, Optional, Pattern, Sequence, Tuple

from app.dpe.schemas import PIIEntityMatch

# Non-secret words that commonly follow "password is ..." in benign prose
_PASSWORD_STOPWORDS = frozenset(
    {
        "a",
        "an",
        "already",
        "blocked",
        "changed",
        "compromised",
        "correct",
        "disabled",
        "empty",
        "encrypted",
        "expired",
        "forgotten",
        "hashed",
        "hidden",
        "incorrect",
        "invalid",
        "locked",
        "lost",
        "missing",
        "necessary",
        "needed",
        "never",
        "not",
        "now",
        "optional",
        "protected",
        "rejected",
        "required",
        "reset",
        "revoked",
        "saved",
        "secure",
        "set",
        "shared",
        "short",
        "still",
        "stored",
        "strong",
        "the",
        "too",
        "unknown",
        "updated",
        "valid",
        "very",
        "weak",
        "working",
        "wrong",
    }
)

# Words that should not be treated as a PERSON in "my name is <word>"
_PERSON_STOPWORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "confidential",
        "hidden",
        "important",
        "missing",
        "not",
        "private",
        "secret",
        "the",
        "unknown",
    }
)

_ALREADY_REDACTED_RE = re.compile(r"^<[A-Z0-9_]+_REDACTED>$")
_EMAIL_LIKE_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_URL_LIKE_RE = re.compile(r"^(?:https?|ftp|wss?|postgres(?:ql)?|mysql|mongodb|redis)://", re.IGNORECASE)
_PATH_LIKE_RE = re.compile(r"^(?:[A-Za-z]:\\|/|~?/)[^\s]+$")
_UUID_LIKE_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_BARE_TOKEN_RE = re.compile(r"(?<!\S)([^\s\"'`;,<>()\[\]{}]{8,64})(?!\S)")
_PASSWORD_SPECIAL_CHARS = frozenset("!@#$%^&*?~")


@dataclass(frozen=True)
class _CredentialRule:
    entity_type: str
    pattern: Pattern[str]
    group_index: int
    score: float
    stopwords: Optional[frozenset] = None


_CREDENTIAL_RULES: Tuple[_CredentialRule, ...] = (
    # --- PASSWORD RULES ---
    # 1. Quoted password: password="my secret", password is 'abc 123', pass: "xyz"
    _CredentialRule(
        entity_type="PASSWORD",
        pattern=re.compile(
            r"(?i)\b(?:password|passwd|pwd|passcode|passphrase|pass|pin)\b"
            r"\s*(?:is(?:\s+set\s+to)?|set\s+to|=|:)\s*([\"'])(.+?)\1"
        ),
        group_index=2,
        score=0.95,
    ),
    # 2. Explicit KV assignment: password=hunter2, pwd: MyP@ss1!, pass=12345, pin: 4829
    _CredentialRule(
        entity_type="PASSWORD",
        pattern=re.compile(
            r"(?i)\b(?:password|passwd|pwd|passcode|passphrase|pass|pin)\b"
            r"\s*(?:=|:)\s*([^\s\"'`;,]+?)(?=[.,;:]*(?:\s|$))"
        ),
        group_index=1,
        score=0.95,
    ),
    # 3. Natural-language phrasing: "my password is hunter2", "my pass is X", "secret is Y"
    _CredentialRule(
        entity_type="PASSWORD",
        pattern=re.compile(
            r"(?i)\b(?:password|passwd|pwd|passcode|passphrase|pin|my\s+pass|my\s+secret)\b"
            r"\s+(?:is(?:\s+set\s+to)?|set\s+to)\s+([^\s\"'`;,]+?)(?=[.,;:]*(?:\s|$))"
        ),
        group_index=1,
        score=0.90,
        stopwords=_PASSWORD_STOPWORDS,
    ),
    # 4. URI embedded credentials: https://user:MyPass123@host
    _CredentialRule(
        entity_type="PASSWORD",
        pattern=re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s:/@]+:([^\s/@]+)@[^\s/]+"),
        group_index=1,
        score=0.96,
    ),
    # --- API KEY / SECRET TOKEN RULES ---
    # 5. Known provider secret prefixes (context-independent)
    _CredentialRule(
        entity_type="API_KEY",
        pattern=re.compile(r"\b(sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,})\b"),
        group_index=1,
        score=0.98,
    ),
    _CredentialRule(
        entity_type="API_KEY",
        pattern=re.compile(
            r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"
        ),
        group_index=1,
        score=0.98,
    ),
    _CredentialRule(
        entity_type="API_KEY",
        pattern=re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
        group_index=1,
        score=0.95,
    ),
    _CredentialRule(
        entity_type="API_KEY",
        pattern=re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b"),
        group_index=1,
        score=0.95,
    ),
    _CredentialRule(
        entity_type="API_KEY",
        pattern=re.compile(r"(?i)\bBearer\s+([A-Za-z0-9._~+/-]{16,}=*)\b"),
        group_index=1,
        score=0.92,
    ),
    # 6. Context-assigned API keys / secrets / tokens (quoted)
    _CredentialRule(
        entity_type="API_KEY",
        pattern=re.compile(
            r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|"
            r"bearer[_-]?token|client[_-]?secret|private[_-]?key|secret)\b"
            r"\s*(?:is|=|:)\s*([\"'])(.+?)\1"
        ),
        group_index=2,
        score=0.95,
    ),
    # 7. Context-assigned API keys / secrets / tokens (unquoted KV)
    _CredentialRule(
        entity_type="API_KEY",
        pattern=re.compile(
            r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|"
            r"bearer[_-]?token|client[_-]?secret|private[_-]?key)\b"
            r"\s*(?:=|:)\s*([^\s\"'`;,]+?)(?=[.,;:]*(?:\s|$))"
        ),
        group_index=1,
        score=0.92,
    ),
    # --- PERSON CONTEXT FALLBACK ---
    # 8. Explicit name introduction (catches lowercase/non-Western names missed by spaCy NER)
    _CredentialRule(
        entity_type="PERSON",
        pattern=re.compile(
            r"(?i)\bmy\s+name\s+is\s+"
            r"([A-Za-z][A-Za-z'-]{1,24}"
            r"(?:\s+(?!(?:and|or|but|so|for|from|with|to|in|on|at|my|your|is|am|are|please|here|now|i)\b)"
            r"[A-Za-z][A-Za-z'-]{1,24})?)"
            r"(?=[.,;!?]?(?:\s|$))"
        ),
        group_index=1,
        score=0.88,
        stopwords=_PERSON_STOPWORDS,
    ),
)


def _is_complex_bare_password(token: str) -> bool:
    """Returns True if an unlabelled token has strong bare-password characteristics.

    Requires length >= 8, at least 3 character classes including at least one
    password symbol (!@#$%^&*+=?~), and excludes URLs, emails, paths, and UUIDs.
    """
    if _ALREADY_REDACTED_RE.match(token):
        return False
    if _EMAIL_LIKE_RE.match(token) or _URL_LIKE_RE.match(token):
        return False
    if _PATH_LIKE_RE.match(token) or _UUID_LIKE_RE.match(token):
        return False
    if "/" in token and not any(ch in _PASSWORD_SPECIAL_CHARS for ch in token):
        return False

    has_upper = any(ch.isupper() for ch in token)
    has_lower = any(ch.islower() for ch in token)
    has_digit = any(ch.isdigit() for ch in token)
    has_symbol = any(ch in _PASSWORD_SPECIAL_CHARS for ch in token)

    class_count = sum((has_upper, has_lower, has_digit, has_symbol))
    return has_symbol and class_count >= 3


def _deduplicate_overlaps(matches: List[PIIEntityMatch]) -> List[PIIEntityMatch]:
    """Resolves overlapping spans by keeping highest-score (then longest) matches."""
    if len(matches) <= 1:
        return matches

    ranked = sorted(
        matches,
        key=lambda m: (-m.score, -(m.end - m.start), m.start),
    )
    accepted: List[PIIEntityMatch] = []
    for candidate in ranked:
        overlaps = any(
            not (candidate.end <= existing.start or candidate.start >= existing.end)
            for existing in accepted
        )
        if not overlaps:
            accepted.append(candidate)

    accepted.sort(key=lambda m: (m.start, m.end))
    return accepted


def detect_credentials(
    text: str,
    entities: Optional[Sequence[str]] = None,
) -> List[PIIEntityMatch]:
    """Detects passwords, API/secret keys, and explicit name introductions."""
    if not text or not text.strip():
        return []

    allowed_entities = (
        set(entities) if entities is not None else {"PASSWORD", "API_KEY", "PERSON"}
    )
    matches: List[PIIEntityMatch] = []

    for rule in _CREDENTIAL_RULES:
        if rule.entity_type not in allowed_entities:
            continue

        for match in rule.pattern.finditer(text):
            value = match.group(rule.group_index)
            if not value or not value.strip():
                continue
            cleaned_val = value.strip()
            if _ALREADY_REDACTED_RE.match(cleaned_val):
                continue
            if rule.stopwords is not None:
                tokens = {t.lower() for t in cleaned_val.split()}
                if tokens & rule.stopwords:
                    continue

            start, end = match.span(rule.group_index)
            matches.append(
                PIIEntityMatch(
                    entity_type=rule.entity_type,
                    start=start,
                    end=end,
                    score=rule.score,
                    text=value,
                )
            )

    # Bare complex password scan (for pasted passwords without context keywords)
    if "PASSWORD" in allowed_entities:
        for match in _BARE_TOKEN_RE.finditer(text):
            raw_token = match.group(1).rstrip(".,;:")
            if len(raw_token) < 8:
                continue
            if _is_complex_bare_password(raw_token):
                start = match.start(1)
                end = start + len(raw_token)
                matches.append(
                    PIIEntityMatch(
                        entity_type="PASSWORD",
                        start=start,
                        end=end,
                        score=0.85,
                        text=raw_token,
                    )
                )

    return _deduplicate_overlaps(matches)


def create_presidio_credential_recognizer():
    """Creates a Presidio EntityRecognizer wrapping detect_credentials()."""
    from presidio_analyzer import EntityRecognizer, RecognizerResult

    class CredentialRecognizer(EntityRecognizer):
        """Presidio recognizer for passwords, API keys, and name introductions."""

        def __init__(self):
            super().__init__(
                supported_entities=["PASSWORD", "API_KEY", "PERSON"],
                supported_language="en",
                name="CredentialRecognizer",
            )

        def load(self) -> None:
            return None

        def analyze(
            self,
            text: str,
            entities: List[str],
            nlp_artifacts=None,
        ) -> List[RecognizerResult]:
            detected = detect_credentials(text=text, entities=entities)
            return [
                RecognizerResult(
                    entity_type=m.entity_type,
                    start=m.start,
                    end=m.end,
                    score=m.score,
                )
                for m in detected
            ]

    return CredentialRecognizer()
