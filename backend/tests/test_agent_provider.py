import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from types import SimpleNamespace

import pytest

from app.agent.provider import ProviderCapacityUnavailable, invoke_provider


class FakeProviderError(Exception):
    def __init__(self, status, headers=None):
        super().__init__("synthetic provider response")
        self.status_code = status
        self.response = SimpleNamespace(headers=headers or {})


class CallableRunnable:
    def __init__(self, call):
        self.call = call

    def invoke(self, value):
        return self.call(value)


def test_provider_calls_are_limited_across_threads():
    slots = threading.BoundedSemaphore(2)
    guard = threading.Lock()
    active = 0
    maximum_active = 0

    def call(value):
        nonlocal active, maximum_active
        with guard:
            active += 1
            maximum_active = max(maximum_active, active)
        time.sleep(0.02)
        with guard:
            active -= 1
        return value

    runnable = CallableRunnable(call)
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(
            pool.map(lambda item: invoke_provider(runnable, item, slots=slots), range(16))
        )

    assert results == list(range(16))
    assert maximum_active <= 2


def test_busy_provider_capacity_returns_without_invoking():
    slots = threading.BoundedSemaphore(1)
    slots.acquire()
    called = False

    def call(_value):
        nonlocal called
        called = True

    with pytest.raises(ProviderCapacityUnavailable):
        invoke_provider(CallableRunnable(call), None, slots=slots, capacity_wait_seconds=0.001)
    assert not called
    slots.release()


def test_rate_limit_retries_once_and_honors_retry_after():
    attempts = 0
    sleeps = []

    def call(_value):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise FakeProviderError(429, {"retry-after": "2"})
        return "ok"

    assert invoke_provider(CallableRunnable(call), None, sleeper=sleeps.append) == "ok"
    assert attempts == 2
    assert sleeps == [2.0]


def test_rate_limit_millisecond_header_is_honored():
    attempts = 0
    sleeps = []

    def call(_value):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise FakeProviderError(429, {"retry-after-ms": "250"})
        return "ok"

    assert invoke_provider(CallableRunnable(call), None, sleeper=sleeps.append) == "ok"
    assert sleeps == [0.25]


def test_rate_limit_http_date_header_is_respected():
    attempts = 0
    sleeps = []
    retry_at = format_datetime(datetime.now(UTC) + timedelta(seconds=2), usegmt=True)

    def call(_value):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise FakeProviderError(429, {"retry-after": retry_at})
        return "ok"

    assert invoke_provider(CallableRunnable(call), None, sleeper=sleeps.append) == "ok"
    assert len(sleeps) == 1
    assert 0 <= sleeps[0] <= 2


def test_rate_limit_without_retry_after_uses_bounded_backoff():
    attempts = 0
    sleeps = []

    def call(_value):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise FakeProviderError(429)
        return "ok"

    assert invoke_provider(CallableRunnable(call), None, sleeper=sleeps.append) == "ok"
    assert attempts == 2
    assert len(sleeps) == 1
    assert 0.5 <= sleeps[0] <= 0.75


def test_exhausted_rate_limit_retries_are_bounded():
    attempts = 0

    def call(_value):
        nonlocal attempts
        attempts += 1
        raise FakeProviderError(429, {"retry-after": "1"})

    with pytest.raises(FakeProviderError):
        invoke_provider(CallableRunnable(call), None, sleeper=lambda _delay: None)
    assert attempts == 2


def test_http_400_is_not_retried_as_a_rate_limit():
    attempts = 0

    def call(_value):
        nonlocal attempts
        attempts += 1
        raise FakeProviderError(400)

    with pytest.raises(FakeProviderError):
        invoke_provider(CallableRunnable(call), None, sleeper=lambda _delay: None)
    assert attempts == 1


def test_long_retry_after_is_not_violated_with_an_early_retry():
    attempts = 0
    sleeps = []

    def call(_value):
        nonlocal attempts
        attempts += 1
        raise FakeProviderError(429, {"retry-after": "120"})

    with pytest.raises(FakeProviderError):
        invoke_provider(CallableRunnable(call), None, sleeper=sleeps.append)
    assert attempts == 1
    assert sleeps == []
