from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.schemas import LoginIn, RegistrationIn, UserOut
from app.auth.service import (
    authenticate_user,
    clear_auth_cookies,
    create_authenticated_session,
    register_user,
    require_allowed_origin,
    require_authenticated,
)
from app.core.config import Settings
from app.core.database import get_session
from app.db.models.user import User

router = APIRouter(prefix="/api/v1/auth", tags=["authentication"])
SessionDep = Annotated[AsyncSession, Depends(get_session)]
UserDep = Annotated[User, Depends(require_authenticated)]


@router.post("/register", response_model=UserOut, status_code=201)
async def register(payload: RegistrationIn, request: Request, session: SessionDep) -> User:
    settings: Settings = request.app.state.settings
    require_allowed_origin(request, settings)
    return await register_user(session, payload.full_name, payload.email, payload.password)


@router.post("/login", response_model=UserOut)
async def login(
    payload: LoginIn,
    request: Request,
    response: Response,
    session: SessionDep,
) -> User:
    settings: Settings = request.app.state.settings
    require_allowed_origin(request, settings)
    user = await authenticate_user(session, request, payload.email, payload.password)
    await create_authenticated_session(session, user, response, settings)
    return user


@router.get("/me", response_model=UserOut)
async def current_user(user: UserDep) -> User:
    return user


@router.post("/logout", status_code=204)
async def logout(
    request: Request,
    response: Response,
    session: SessionDep,
    _user: UserDep,
) -> Response:
    auth_session = request.state.auth_session
    await session.delete(auth_session)
    await session.commit()
    clear_auth_cookies(response, request.app.state.settings)
    response.status_code = 204
    return response
