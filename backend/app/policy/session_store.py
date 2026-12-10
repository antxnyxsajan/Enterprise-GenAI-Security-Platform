"""Thread-safe sliding-window session tracker and temporary ban store for Module 4.

Addresses two concurrency/correctness gaps in naive TTLCache usage:
1. Per-strike sliding window: Each recorded score carries its own timestamp inside a
   per-user deque so a strike at t=55s does NOT expire simultaneously with a strike at t=0s.
2. Thread safety: All reads, prunes, and writes are guarded by a threading.Lock.
3. Deterministic testing: Accepts an injectable monotonic clock function.
"""

from collections import deque
import threading
import time
from typing import Callable, Deque, Optional, Tuple

from cachetools import TTLCache

from app.config import settings


class SessionStore:
    """Tracks per-user risk scores over a sliding window and manages temporary bans."""

    def __init__(
        self,
        window_seconds: Optional[int] = None,
        ban_duration_seconds: Optional[int] = None,
        max_users: int = 10_000,
        clock: Optional[Callable[[], float]] = None,
    ):
        self.window_seconds = (
            settings.policy_window_seconds if window_seconds is None else window_seconds
        )
        self.ban_duration_seconds = (
            settings.policy_ban_duration_seconds
            if ban_duration_seconds is None
            else ban_duration_seconds
        )
        self.max_users = max_users
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()

        # Bounded caches with automatic TTL eviction using the injected clock
        self._session_scores: TTLCache = TTLCache(
            maxsize=max_users,
            ttl=max(1, self.window_seconds * 2),
            timer=self._clock,
        )
        self._banned_users: TTLCache = TTLCache(
            maxsize=max_users,
            ttl=max(1, self.ban_duration_seconds),
            timer=self._clock,
        )

    def _prune_user_scores(self, user_id: str, now: float) -> Deque[Tuple[float, float]]:
        """Removes score entries outside the active sliding window."""
        history = self._session_scores.get(user_id)
        if history is None:
            history = deque()
            self._session_scores[user_id] = history
            return history

        cutoff = now - self.window_seconds
        while history and history[0][0] < cutoff:
            history.popleft()
        return history

    def record_score(self, user_id: str, score: float) -> int:
        """Records a prompt's risk score for user_id and returns active window entry count."""
        with self._lock:
            now = self._clock()
            history = self._prune_user_scores(user_id, now)
            history.append((now, float(score)))
            # Refresh TTLCache entry timestamp on write
            self._session_scores[user_id] = history
            return len(history)

    def recent_high_scores(self, user_id: str, threshold: float) -> int:
        """Counts how many scores >= threshold fall within the active sliding window."""
        with self._lock:
            now = self._clock()
            history = self._session_scores.get(user_id)
            if not history:
                return 0
            cutoff = now - self.window_seconds
            while history and history[0][0] < cutoff:
                history.popleft()
            return sum(1 for _, score in history if score >= threshold)

    def is_banned(self, user_id: str) -> bool:
        """Returns True if user_id currently has an active temporary ban."""
        with self._lock:
            return user_id in self._banned_users

    def ban_remaining_seconds(self, user_id: str) -> float:
        """Returns remaining ban duration in seconds, or 0.0 if not banned."""
        with self._lock:
            expiry_ts = self._banned_users.get(user_id)
            if expiry_ts is None:
                return 0.0
            return max(0.0, round(float(expiry_ts) - self._clock(), 3))

    def ban(self, user_id: str) -> None:
        """Temporarily bans user_id for ban_duration_seconds."""
        with self._lock:
            now = self._clock()
            self._banned_users[user_id] = now + self.ban_duration_seconds

    def unban(self, user_id: str) -> None:
        """Manually lifts a temporary ban for user_id."""
        with self._lock:
            self._banned_users.pop(user_id, None)

    def reset_user(self, user_id: str) -> None:
        """Clears both active temporary ban and recent strike history for user_id."""
        with self._lock:
            self._banned_users.pop(user_id, None)
            self._session_scores.pop(user_id, None)

    def clear(self) -> None:
        """Clears all tracked session scores and bans."""
        with self._lock:
            self._session_scores.clear()
            self._banned_users.clear()


_default_session_store: Optional[SessionStore] = None


def get_default_session_store() -> SessionStore:
    """Returns the shared process-wide SessionStore singleton."""
    global _default_session_store
    if _default_session_store is None:
        _default_session_store = SessionStore()
    return _default_session_store
