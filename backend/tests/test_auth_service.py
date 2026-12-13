from datetime import UTC, datetime, timedelta
from http.cookies import SimpleCookie
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException, Request, Response
from sqlalchemy.exc import IntegrityError

from app.auth.service import (
    CSRF_COOKIE,
    PASSWORD_HASHER,
    SESSION_COOKIE,
    authenticate_user,
    check_login_limit,
    create_authenticated_session,
    normalize_email,
    register_user,
    require_authenticated,
    verify_password,
)
from app.core.config import Settings
from app.db.models.user import LoginAttempt, User, UserSession


class AuthSession:
    def __init__(self, scalar_values=(), fail_commit=False):
        self.scalar_values = iter(scalar_values)
        self.fail_commit = fail_commit
        self.added = []
        self.execute = AsyncMock()
        self.commit = AsyncMock(side_effect=self._commit)
        self.refresh = AsyncMock()
        self.delete = AsyncMock()
        self.rollback = AsyncMock()

    async def scalar(self, _statement):
        return next(self.scalar_values)

    def add(self, value):
        self.added.append(value)

    async def _commit(self):
        if self.fail_commit:
            raise IntegrityError("insert", {}, Exception("duplicate"))


def request_for(method="GET", headers=None, cookies=None):
    request_headers = [
        (key.lower().encode(), value.encode()) for key, value in (headers or {}).items()
    ]
    if cookies:
        request_headers.append(
            (
                b"cookie",
                "; ".join(f"{key}={value}" for key, value in cookies.items()).encode(),
            )
        )
    scope = {
        "type": "http",
        "method": method,
        "path": "/api/v1/auth/me",
        "headers": request_headers,
        "query_string": b"",
        "server": ("testserver", 80),
        "client": ("127.0.0.1", 1234),
        "scheme": "http",
        "app": SimpleNamespace(
            state=SimpleNamespace(settings=Settings(database_url="postgresql://x:x@localhost/x"))
        ),
    }
    return Request(scope)


def test_normalizes_email_and_uses_argon2_password_hash():
    assert normalize_email("  User@Example.COM ") == "user@example.com"
    hashed = PASSWORD_HASHER.hash("synthetic-password-value")
    assert hashed.startswith("$argon2id$")
    assert hashed != "synthetic-password-value"
    assert verify_password(hashed, "synthetic-password-value")
    assert not verify_password(hashed, "wrong-password")


@pytest.mark.asyncio
async def test_registration_persists_normalized_email_and_only_password_hash():
    session = AuthSession()
    user = await register_user(
        session, "  Example User ", "User@Example.COM", "synthetic-password-value"
    )
    assert user.full_name == "Example User"
    assert user.email == "user@example.com"
    assert user.password_hash.startswith("$argon2id$")
    assert "synthetic-password-value" not in user.password_hash
    assert session.added == [user]
    session.commit.assert_awaited_once()


@pytest.mark.asyncio
async def test_duplicate_registration_returns_safe_conflict():
    session = AuthSession(fail_commit=True)
    with pytest.raises(HTTPException) as error:
        await register_user(session, "Example", "user@example.com", "synthetic-password-value")
    assert error.value.status_code == 409
    assert "sign in" in error.value.detail


@pytest.mark.asyncio
async def test_login_success_clears_attempts_and_failure_is_generic():
    user = User(
        id=uuid4(),
        full_name="Example",
        email="user@example.com",
        password_hash=PASSWORD_HASHER.hash("synthetic-password-value"),
    )
    session = AuthSession([0, user])
    request = request_for()
    authenticated = await authenticate_user(
        session, request, "USER@example.com", "synthetic-password-value"
    )
    assert authenticated is user
    session.execute.assert_awaited_once()

    failed = AuthSession([0, None])
    with pytest.raises(HTTPException) as error:
        await authenticate_user(failed, request, "missing@example.com", "wrong-password")
    assert error.value.status_code == 401
    assert error.value.detail == "Email or password is incorrect."
    assert isinstance(failed.added[0], LoginAttempt)


@pytest.mark.asyncio
async def test_login_limit_is_bounded():
    session = AuthSession([8])
    with pytest.raises(HTTPException) as error:
        await check_login_limit(session, "synthetic-bucket-hash")
    assert error.value.status_code == 429
    assert error.value.headers["Retry-After"] == "900"


@pytest.mark.asyncio
async def test_session_cookies_are_opaque_and_http_only_for_session():
    session = AuthSession()
    user = User(
        id=uuid4(), full_name="Example", email="user@example.com", password_hash="not-returned"
    )
    response = Response()
    settings = Settings(database_url="postgresql://x:x@localhost/x", app_env="production")
    await create_authenticated_session(session, user, response, settings)
    auth = response.headers.getlist("set-cookie")
    assert len(auth) == 2
    assert any(
        SESSION_COOKIE in value and "httponly" in value.lower() and "secure" in value.lower()
        for value in auth
    )
    assert any(CSRF_COOKIE in value and "httponly" not in value.lower() for value in auth)
    stored = session.added[0]
    assert isinstance(stored, UserSession)
    cookies = SimpleCookie()
    for value in auth:
        cookies.load(value)
    assert stored.token_hash != cookies[SESSION_COOKIE].value
    assert stored.expires_at > datetime.now(UTC) + timedelta(days=13)


@pytest.mark.asyncio
async def test_authenticated_post_requires_matching_csrf_and_origin():
    user = User(id=uuid4(), full_name="Example", email="user@example.com", password_hash="hash")
    auth_session = UserSession(
        user_id=user.id,
        token_hash="unused",
        csrf_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        expires_at=datetime.now(UTC) + timedelta(days=1),
    )
    from app.auth.service import hash_value

    csrf = "synthetic-csrf-token"
    auth_session.csrf_hash = hash_value(csrf)

    class Result:
        def first(self):
            return auth_session, user

    session = AuthSession()
    session.execute = AsyncMock(return_value=Result())
    request = request_for(
        "POST",
        {"origin": "http://localhost:3000", "x-csrf-token": csrf},
        {SESSION_COOKIE: "synthetic-session-token", CSRF_COOKIE: csrf},
    )
    request.app.state.settings = Settings(
        database_url="postgresql://x:x@localhost/x",
        cors_origins="http://localhost:3000",
    )
    returned = await require_authenticated(request, session)
    assert returned is user
    assert request.state.auth_user is user

    invalid_request = request_for(
        "POST",
        {"origin": "http://localhost:3000", "x-csrf-token": "wrong"},
        {SESSION_COOKIE: "synthetic-session-token", CSRF_COOKIE: csrf},
    )
    invalid_request.app.state.settings = request.app.state.settings
    with pytest.raises(HTTPException) as error:
        await require_authenticated(invalid_request, session)
    assert error.value.status_code == 403
