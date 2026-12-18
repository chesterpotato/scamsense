"""Uniform JSON error responses.

Every error body is ``{"error": <code>, "detail": <zh-TW message>}``. Messages are fixed
strings: request data, upstream details and stack traces never reach the client.
"""

from __future__ import annotations

from collections.abc import Mapping

from fastapi import Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from .validation import InvalidDomain

ERROR_MESSAGES: Mapping[str, str] = {
    "invalid_request": "請求格式不正確",
    "invalid_domain": "網域格式不正確",
    "forbidden": "不允許這個請求",
    "not_found": "找不到這個資源",
    "method_not_allowed": "不支援這個請求方法",
    "payload_too_large": "請求內容過大",
    "rate_limited": "請求太頻繁，請稍後再試",
    "blocklist_unavailable": "165 詐騙網站清單尚未載入，請稍後再試",
    "internal_error": "伺服器發生錯誤，請稍後再試",
    "http_error": "無法處理這個請求",
}

_CODE_BY_STATUS: Mapping[int, str] = {
    400: "invalid_request",
    403: "forbidden",
    404: "not_found",
    405: "method_not_allowed",
    413: "payload_too_large",
    422: "invalid_request",
    429: "rate_limited",
    500: "internal_error",
}


def error_response(
    status_code: int, code: str, headers: Mapping[str, str] | None = None
) -> JSONResponse:
    """Build the JSON error response for ``code`` (a key of :data:`ERROR_MESSAGES`)."""
    return JSONResponse(
        {"error": code, "detail": ERROR_MESSAGES[code]},
        status_code=status_code,
        headers=dict(headers) if headers else None,
    )


async def http_exception_handler(_request: Request, exc: StarletteHTTPException) -> JSONResponse:
    """Render HTTP errors raised by routes or the framework (404, 405, 413, ...)."""
    if isinstance(exc.detail, str) and exc.detail in ERROR_MESSAGES:
        code = exc.detail
    else:
        code = _CODE_BY_STATUS.get(exc.status_code, "http_error")
    return error_response(exc.status_code, code, headers=exc.headers)


async def validation_exception_handler(_request: Request, _exc: Exception) -> JSONResponse:
    """Malformed bodies get a generic 422; FastAPI's default would echo the input back."""
    return error_response(422, "invalid_request")


async def invalid_domain_handler(_request: Request, _exc: Exception) -> JSONResponse:
    """A well-formed request whose domain fails validation (spec section 6.2)."""
    return error_response(422, "invalid_domain")


EXCEPTION_HANDLERS = {
    StarletteHTTPException: http_exception_handler,
    RequestValidationError: validation_exception_handler,
    InvalidDomain: invalid_domain_handler,
}
