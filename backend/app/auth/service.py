import hashlib
import hmac
import re
import secrets
from datetime import UTC, datetime, timedelta
from typing import Annotated

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import Depends, HTTPException, Request, Response
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.database import get_session
from app.db.models.user import LoginAttempt, User, UserSession

SESSION_COOKIE = "hallucinot_session"
CSRF_COOKIE = "hallucinot_csrf"
SESSION_LIFETIME = timedelta(days=14)
LOGIN_WINDOW = timedelta(minutes=15)
MAX_LOGIN_ATTEMPTS = 8
PASSWORD_HASHER = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)
DUMMY_PASSWORD_HASH = PASSWORD_HASHER.hash(secrets.token_hex(32))
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def normalize_email(value: str) -> str:
    email = value.strip().casefold()
    if len(email) > 320 or not EMAIL_RE.fullmatch(email):
        raise HTTPException(status_code=422, detail="Enter a valid email address.")
    return email


def hash_value(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def login_bucket(email: str, request: Request) -> str:
    address = request.client.host if request.client else "unknown"
    return hash_value(f"{email}\0{address}")


def secure_cookie(settings: Settings) -> bool:
    return settings.app_env.casefold() in {"prod", "production"}


def require_allowed_origin(request: Request, settings: Settings) -> None:
    origin = request.headers.get("origin")
    if not origin or origin not in settings.cors_origin_list:
        raise HTTPException(status_code=403, detail="This request origin is not allowed.")


async def check_login_limit(session: AsyncSession, bucket: str) -> None:
    cutoff = datetime.now(UTC) - LOGIN_WINDOW
    count = await session.scalar(
        select(func.count())
        .select_from(LoginAttempt)
        .where(LoginAttempt.bucket_hash == bucket, LoginAttempt.created_at >= cutoff)
    )
    if (count or 0) >= MAX_LOGIN_ATTEMPTS:
        raise HTTPException(
            status_code=429,
            detail="Too many sign-in attempts. Wait 15 minutes, then try again.",
            headers={"Retry-After": "900"},
        )


async def record_login_failure(session: AsyncSession, bucket: str) -> None:
    session.add(LoginAttempt(bucket_hash=bucket))
    await session.execute(
        delete(LoginAttempt).where(LoginAttempt.created_at < datetime.now(UTC) - timedelta(days=1))
    )
    await session.commit()


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return PASSWORD_HASHER.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


async def create_authenticated_session(
    session: AsyncSession,
    user: User,
    response: Response,
    settings: Settings,
) -> None:
    raw_token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)
    expires_at = datetime.now(UTC) + SESSION_LIFETIME
    session.add(
        UserSession(
            user_id=user.id,
            token_hash=hash_value(raw_token),
            csrf_hash=hash_value(csrf_token),
            expires_at=expires_at,
        )
    )
    await session.commit()
    cookie_options = {
        "secure": secure_cookie(settings),
        "samesite": "lax",
        "path": "/",
        "max_age": int(SESSION_LIFETIME.total_seconds()),
    }
    response.set_cookie(SESSION_COOKIE, raw_token, httponly=True, **cookie_options)
    response.set_cookie(CSRF_COOKIE, csrf_token, httponly=False, **cookie_options)


def clear_auth_cookies(response: Response, settings: Settings) -> None:
    cookie_options = {"secure": secure_cookie(settings), "samesite": "lax", "path": "/"}
    response.delete_cookie(SESSION_COOKIE, httponly=True, **cookie_options)
    response.delete_cookie(CSRF_COOKIE, httponly=False, **cookie_options)


async def require_authenticated(
    request: Request,
    session: Annotated[AsyncSession, Depends(get_session)],
) -> User:
    settings: Settings = request.app.state.settings
    raw_token = request.cookies.get(SESSION_COOKIE)
    if not raw_token:
        raise HTTPException(status_code=401, detail="Sign in to continue.")
    row = (
        await session.execute(
            select(UserSession, User)
            .join(User, User.id == UserSession.user_id)
            .where(UserSession.token_hash == hash_value(raw_token))
        )
    ).first()
    if row is None:
        raise HTTPException(status_code=401, detail="Your session has expired. Sign in again.")
    auth_session, user = row
    now = datetime.now(UTC)
    if auth_session.expires_at <= now:
        await session.delete(auth_session)
        await session.commit()
        raise HTTPException(status_code=401, detail="Your session has expired. Sign in again.")

    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        require_allowed_origin(request, settings)
        csrf_cookie = request.cookies.get(CSRF_COOKIE, "")
        csrf_header = request.headers.get("x-csrf-token", "")
        if (
            not csrf_cookie
            or not csrf_header
            or not hmac.compare_digest(csrf_cookie, csrf_header)
            or not hmac.compare_digest(hash_value(csrf_cookie), auth_session.csrf_hash)
        ):
            raise HTTPException(status_code=403, detail="This request could not be verified.")

    request.state.auth_user = user
    request.state.auth_session = auth_session
    return user


async def register_user(
    session: AsyncSession, full_name: str, email_value: str, password: str
) -> User:
    name = " ".join(full_name.split())
    if not name:
        raise HTTPException(status_code=422, detail="Enter your name.")
    email = normalize_email(email_value)
    user = User(full_name=name, email=email, password_hash=PASSWORD_HASHER.hash(password))
    session.add(user)
    try:
        await session.commit()
        await session.refresh(user)
    except IntegrityError:
        await session.rollback()
        raise HTTPException(
            status_code=409,
            detail="If you already registered with this email, sign in. Otherwise, try again.",
        ) from None
    return user


async def authenticate_user(
    session: AsyncSession, request: Request, email_value: str, password: str
) -> User:
    email = normalize_email(email_value)
    bucket = login_bucket(email, request)
    await check_login_limit(session, bucket)
    user = await session.scalar(select(User).where(User.email == email))
    stored_hash = user.password_hash if user else DUMMY_PASSWORD_HASH
    if not verify_password(stored_hash, password) or user is None:
        await record_login_failure(session, bucket)
        raise HTTPException(status_code=401, detail="Email or password is incorrect.") from None
    await session.execute(delete(LoginAttempt).where(LoginAttempt.bucket_hash == bucket))
    await session.commit()
    return user
