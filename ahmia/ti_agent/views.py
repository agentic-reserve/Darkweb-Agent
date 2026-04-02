"""TI Agent: JWT auth API + optional browser console with session-stored refresh token."""
from __future__ import annotations

import base64
import json
from functools import wraps
from typing import Any, Callable

from django.conf import settings as dj_settings
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.shortcuts import redirect
from django.views import View
from django.views.decorators.csrf import csrf_exempt
from django.views.generic import TemplateView

from ahmia.views import TokenMixin

from .capabilities import VALID_CODES, capability_dict_list
from .credentials import validate_client_credentials
from .jwt_utils import (
    issue_tokens,
    jwt_secret,
    mint_access_token,
    verify_access,
    verify_refresh,
)
from .openrouter_agent import analyze_capability

SESSION_REFRESH_KEY = "ti_refresh_token"
SESSION_SUB_KEY = "ti_client_sub"


def _json_body(request: HttpRequest) -> dict[str, Any]:
    try:
        raw = request.body.decode("utf-8") or "{}"
        return json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {}


def _auth_error(message: str, status: int = 400) -> JsonResponse:
    return JsonResponse({"error": message}, status=status)


def require_ti_access(view_func: Callable[..., HttpResponse]) -> Callable[..., HttpResponse]:
    @wraps(view_func)
    def _wrapped(request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        auth = (request.headers.get("Authorization") or "").strip()
        if not auth.startswith("Bearer "):
            return _auth_error("missing_or_invalid_authorization", 401)
        token = auth[7:].strip()
        payload = verify_access(token)
        if not payload:
            return _auth_error("invalid_or_expired_access_token", 401)
        request.ti_sub = payload.get("sub")  # type: ignore[attr-defined]
        return view_func(request, *args, **kwargs)

    return _wrapped


@csrf_exempt
def auth_token(request: HttpRequest) -> JsonResponse:
    """POST JSON {client_id, client_secret} or HTTP Basic — returns access + refresh JWTs."""
    if request.method != "POST":
        return _auth_error("method_not_allowed", 405)

    if not jwt_secret():
        return _auth_error(
            "ti_jwt_not_configured_set_TI_JWT_SECRET_min_32_chars",
            503,
        )

    client_id = ""
    client_secret = ""
    basic = request.headers.get("Authorization") or ""
    if basic.startswith("Basic "):
        try:
            raw = base64.b64decode(basic[6:].strip()).decode("utf-8")
            if ":" in raw:
                client_id, client_secret = raw.split(":", 1)
        except (ValueError, UnicodeDecodeError):
            pass
    if not client_id:
        body = _json_body(request)
        client_id = (body.get("client_id") or "").strip()
        client_secret = (body.get("client_secret") or "").strip()

    if not validate_client_credentials(client_id, client_secret):
        return _auth_error("invalid_client_credentials", 401)

    try:
        access, refresh = issue_tokens(client_id)
    except ValueError as exc:
        return _auth_error(str(exc), 503)

    ttl = int(getattr(dj_settings, "TI_ACCESS_TOKEN_TTL_SEC", 900))
    return JsonResponse(
        {
            "token_type": "Bearer",
            "access_token": access,
            "expires_in": ttl,
            "refresh_token": refresh,
        }
    )


@csrf_exempt
def auth_refresh(request: HttpRequest) -> JsonResponse:
    """POST JSON {refresh_token} — returns new access_token (same refresh rotated optional)."""
    if request.method != "POST":
        return _auth_error("method_not_allowed", 405)

    if not jwt_secret():
        return _auth_error(
            "ti_jwt_not_configured_set_TI_JWT_SECRET_min_32_chars",
            503,
        )

    body = _json_body(request)
    refresh_tok = (body.get("refresh_token") or "").strip()
    payload = verify_refresh(refresh_tok)
    if not payload:
        return _auth_error("invalid_or_expired_refresh_token", 401)

    sub = (payload.get("sub") or "").strip()
    if not sub:
        return _auth_error("invalid_token_subject", 401)

    try:
        access = mint_access_token(sub)
    except ValueError as exc:
        return _auth_error(str(exc), 503)

    ttl = int(getattr(dj_settings, "TI_ACCESS_TOKEN_TTL_SEC", 900))
    return JsonResponse(
        {
            "token_type": "Bearer",
            "access_token": access,
            "expires_in": ttl,
            "refresh_token": refresh_tok,
        }
    )


@csrf_exempt
@require_ti_access
def capabilities_list(request: HttpRequest) -> JsonResponse:
    if request.method != "GET":
        return _auth_error("method_not_allowed", 405)
    return JsonResponse({"capabilities": capability_dict_list()})


@csrf_exempt
@require_ti_access
def query_capability(request: HttpRequest) -> JsonResponse:
    if request.method != "POST":
        return _auth_error("method_not_allowed", 405)

    body = _json_body(request)
    code = (body.get("capability") or body.get("code") or "").strip().upper()
    q = (body.get("query") or body.get("q") or "").strip()

    if code not in VALID_CODES:
        return _auth_error(
            f"invalid_capability_use_one_of_{','.join(sorted(VALID_CODES))}",
            400,
        )
    if len(q) > 120_000:
        return _auth_error("query_too_large", 400)
    if not q:
        return _auth_error("missing_query", 400)

    analysis, err = analyze_capability(code, q)
    payload: dict[str, Any] = {
        "capability": code,
        "integration_status": "openrouter_synthesis",
        "note": (
            "Live feeds (breach DBs, Telegram, dark web indexes) are not queried unless "
            "you connect lawful provider APIs server-side."
        ),
    }
    if err:
        payload["analysis"] = None
        payload["error"] = err
        status = 503 if "Configure OPENROUTER" in err else 502
        return JsonResponse(payload, status=status)

    payload["analysis"] = analysis
    return JsonResponse(payload)


class TiAgentPortalView(TokenMixin, TemplateView):
    """Login + query UI; stores refresh JWT server-side in session after successful login."""

    template_name = "ti_agent/console.html"

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx["ti_authenticated"] = bool(self.request.session.get(SESSION_REFRESH_KEY))
        ctx["ti_client_sub"] = self.request.session.get(SESSION_SUB_KEY) or ""
        ctx["ti_jwt_ready"] = bool(jwt_secret())
        ctx["ti_credentials_configured"] = bool(
            (getattr(dj_settings, "TI_CLIENT_ID", "") or "").strip()
            and (getattr(dj_settings, "TI_CLIENT_SECRET", "") or "").strip()
        )
        ctx["capabilities"] = capability_dict_list()
        ctx["query_result"] = self.request.session.pop("ti_last_result", None)
        ctx["query_error"] = self.request.session.pop("ti_last_error", None)
        return ctx


class TiAgentLoginView(View):
    """POST: validate client credentials, store refresh token in session (signed session cookie)."""

    http_method_names = ["post"]

    def post(self, request: HttpRequest) -> HttpResponse:
        if not jwt_secret():
            request.session["ti_last_error"] = "TI_JWT_SECRET is not set (min 32 characters)."
            return redirect("ti-agent-portal")

        cid = (request.POST.get("client_id") or "").strip()
        csec = (request.POST.get("client_secret") or "").strip()
        if not validate_client_credentials(cid, csec):
            request.session["ti_last_error"] = "Invalid client credentials."
            return redirect("ti-agent-portal")

        try:
            _access, refresh = issue_tokens(cid)
        except ValueError as exc:
            request.session["ti_last_error"] = str(exc)
            return redirect("ti-agent-portal")

        request.session[SESSION_REFRESH_KEY] = refresh
        request.session[SESSION_SUB_KEY] = cid
        request.session.pop("ti_last_error", None)
        return redirect("ti-agent-portal")


class TiAgentQueryView(View):
    """POST: mint access from session refresh, run capability analysis (server-side only)."""

    http_method_names = ["post"]

    def post(self, request: HttpRequest) -> HttpResponse:
        refresh_tok = request.session.get(SESSION_REFRESH_KEY)
        if not refresh_tok:
            request.session["ti_last_error"] = "Not logged in."
            return redirect("ti-agent-portal")

        payload = verify_refresh(refresh_tok)
        if not payload:
            request.session.pop(SESSION_REFRESH_KEY, None)
            request.session.pop(SESSION_SUB_KEY, None)
            request.session["ti_last_error"] = "Session expired; log in again."
            return redirect("ti-agent-portal")

        code = (request.POST.get("capability") or "").strip().upper()
        q = (request.POST.get("query") or "").strip()
        if code not in VALID_CODES:
            request.session["ti_last_error"] = "Invalid capability."
            return redirect("ti-agent-portal")
        if not q:
            request.session["ti_last_error"] = "Enter a query or paste."
            return redirect("ti-agent-portal")
        if len(q) > 120_000:
            request.session["ti_last_error"] = "Input too large."
            return redirect("ti-agent-portal")

        analysis, err = analyze_capability(code, q)
        if err:
            request.session["ti_last_error"] = err
        else:
            request.session["ti_last_result"] = analysis
        return redirect("ti-agent-portal")


class TiAgentLogoutView(View):
    http_method_names = ["post"]

    def post(self, request: HttpRequest) -> HttpResponse:
        request.session.pop(SESSION_REFRESH_KEY, None)
        request.session.pop(SESSION_SUB_KEY, None)
        return redirect("ti-agent-portal")
