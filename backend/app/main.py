from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.agent.router import router as agent_router
from app.auth.router import router as auth_router
from app.core.config import get_settings
from app.core.lifespan import lifespan
from app.core.middleware import RequestBodyLimitMiddleware
from app.modules.dashboard.router import router as dashboard_router
from app.modules.health.router import router as health_router
from app.projects.router import router as projects_router
from app.reports.router import router as reports_router
from app.scans.findings import router as findings_router
from app.scans.router import router as scans_router


def create_app() -> FastAPI:
    settings = get_settings()
    application = FastAPI(title=settings.app_name, version="0.1.0", lifespan=lifespan)
    application.add_middleware(
        RequestBodyLimitMiddleware, max_bytes=settings.zip_max_bytes + 1024 * 1024
    )
    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "X-CSRF-Token"],
    )
    application.include_router(health_router)
    application.include_router(auth_router)
    application.include_router(dashboard_router)
    application.include_router(projects_router)
    application.include_router(scans_router)
    application.include_router(findings_router)
    application.include_router(reports_router)
    application.include_router(agent_router)

    @application.exception_handler(HTTPException)
    async def api_error_response(request: Request, error: HTTPException) -> JSONResponse:
        del request
        code_by_status = {
            404: "not_found",
            409: "conflict",
            413: "upload_too_large",
            422: "invalid_request",
            429: "capacity_limited",
            503: "service_unavailable",
        }
        message = (
            error.detail if isinstance(error.detail, str) else "Request could not be completed."
        )
        return JSONResponse(
            status_code=error.status_code,
            content={
                "error": {
                    "code": code_by_status.get(error.status_code, "request_failed"),
                    "message": message,
                    "details": {},
                }
            },
            headers=error.headers,
        )

    @application.exception_handler(RequestValidationError)
    async def sanitized_validation_error(
        request: Request, error: RequestValidationError
    ) -> JSONResponse:
        del request
        issues = [
            {
                "loc": issue.get("loc", ()),
                "msg": issue.get("msg", "Invalid value."),
                "type": issue.get("type", "value_error"),
            }
            for issue in error.errors()
        ]
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "validation_error",
                    "message": "Request validation failed.",
                    "details": {"issues": issues},
                }
            },
        )

    return application


app = create_app()
