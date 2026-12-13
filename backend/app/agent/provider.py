"""Process-local limits and bounded retry policy for model-provider calls."""

import random
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any

MAX_CONCURRENT_PROVIDER_CALLS = 2
PROVIDER_CAPACITY_WAIT_SECONDS = 2.0
MAX_RATE_LIMIT_RETRIES = 1
MAX_RETRY_AFTER_SECONDS = 30.0
_provider_slots = threading.BoundedSemaphore(MAX_CONCURRENT_PROVIDER_CALLS)


class ProviderCapacityUnavailable(Exception):
    """No provider-call slot became available within the bounded wait."""


def _exception_chain(error: BaseException):
    current: BaseException | None = error
    visited: set[int] = set()
    while current is not None and id(current) not in visited and len(visited) < 8:
        visited.add(id(current))
        yield current
        current = current.__cause__ or current.__context__


def _status_code(error: BaseException) -> int | None:
    for current in _exception_chain(error):
        status = getattr(current, "status_code", None)
        if status is None:
            status = getattr(getattr(current, "response", None), "status_code", None)
        if isinstance(status, int):
            return status
    return None


def _retry_after_seconds(error: BaseException) -> float | None:
    for current in _exception_chain(error):
        response = getattr(current, "response", None)
        headers = getattr(response, "headers", None)
        if headers is None:
            continue
        try:
            delay_ms = headers.get("retry-after-ms")
            if delay_ms is not None:
                delay = float(delay_ms) / 1000
            else:
                value = headers.get("retry-after")
                if value is None:
                    continue
                try:
                    delay = float(value)
                except (TypeError, ValueError):
                    retry_at = parsedate_to_datetime(str(value))
                    if retry_at.tzinfo is None:
                        retry_at = retry_at.replace(tzinfo=UTC)
                    delay = (retry_at - datetime.now(UTC)).total_seconds()
        except (AttributeError, TypeError, ValueError, OverflowError):
            continue
        if delay >= 0:
            return delay
    return None


def _backoff_seconds(attempt: int) -> float:
    # Small jitter prevents synchronized callers from retrying together.
    return min(2.0, 0.5 * (2**attempt)) + random.uniform(0.0, 0.25)


def invoke_provider(
    runnable: Any,
    input_value: Any,
    *,
    slots: threading.BoundedSemaphore | threading.Semaphore | None = None,
    capacity_wait_seconds: float = PROVIDER_CAPACITY_WAIT_SECONDS,
    sleeper: Callable[[float], None] = time.sleep,
    retry_rate_limits: bool = True,
) -> Any:
    """Invoke one provider operation under a global limit and bounded 429 retry."""
    semaphore = slots or _provider_slots
    for attempt in range(MAX_RATE_LIMIT_RETRIES + 1):
        if not semaphore.acquire(timeout=capacity_wait_seconds):
            raise ProviderCapacityUnavailable from None
        try:
            return runnable.invoke(input_value)
        except Exception as error:
            if (
                _status_code(error) != 429
                or attempt >= MAX_RATE_LIMIT_RETRIES
                or not retry_rate_limits
            ):
                raise
            retry_after = _retry_after_seconds(error)
            delay = retry_after if retry_after is not None else _backoff_seconds(attempt)
            # If the provider asks for a longer wait, stop instead of retrying too early.
            if delay > MAX_RETRY_AFTER_SECONDS:
                raise
        finally:
            semaphore.release()
        sleeper(delay)
    raise RuntimeError("Provider retry policy ended unexpectedly")
