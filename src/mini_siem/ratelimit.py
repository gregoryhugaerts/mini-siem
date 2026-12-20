"""Limits failed login attempts, per username and per client address.

Failures are counted in a sliding window. Once a username or an address has
too many recent failures, further attempts for it are refused until the
oldest failure leaves the window, without even checking the password.

Two limits work together:

* per username (case-insensitive): stops guessing one account's password,
  from however many addresses;
* per client address: stops one client trying a few passwords against
  many accounts.

State lives in memory, so it resets when the backend restarts and isn't
shared between several backend processes. That's fine for one server; a
deployment with several would need a shared store such as Redis.
"""

import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable


class LoginRateLimiter:
    def __init__(
        self,
        max_per_user: int = 5,
        max_per_client: int = 20,
        window_seconds: float = 15 * 60,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.max_per_user = max_per_user
        self.max_per_client = max_per_client
        self.window = window_seconds
        self._clock = clock
        self._failures: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    @staticmethod
    def _user_key(username: str) -> str:
        return "user:" + username.strip().casefold()

    @staticmethod
    def _client_key(client: str) -> str:
        return "client:" + client

    def _recent(self, key: str, now: float) -> deque[float]:
        failures = self._failures[key]
        while failures and failures[0] <= now - self.window:
            failures.popleft()
        if not failures:
            del self._failures[key]  # keep memory bounded
            return deque()
        return failures

    def retry_after(self, username: str, client: str) -> int:
        """Seconds until another attempt is allowed; 0 if allowed now."""
        now = self._clock()
        wait = 0.0
        with self._lock:
            for key, limit in (
                (self._user_key(username), self.max_per_user),
                (self._client_key(client), self.max_per_client),
            ):
                failures = self._recent(key, now)
                if len(failures) >= limit:
                    # Blocked until enough failures age out to drop below the limit.
                    wait = max(wait, failures[len(failures) - limit] + self.window - now)
        return int(wait) + 1 if wait > 0 else 0

    def record_failure(self, username: str, client: str) -> None:
        now = self._clock()
        with self._lock:
            self._failures[self._user_key(username)].append(now)
            self._failures[self._client_key(client)].append(now)

    def record_success(self, username: str) -> None:
        """Clears the username's failures. The client's count is kept, so
        logging in to one account doesn't reset guessing at others."""
        with self._lock:
            self._failures.pop(self._user_key(username), None)

    def reset(self) -> None:
        with self._lock:
            self._failures.clear()
