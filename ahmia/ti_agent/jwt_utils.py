"""JWT access/refresh tokens (HS256) for the TI Agent API."""
from __future__ import annotations

import time
from typing import Any, Optional, Tuple

import jwt
from django.conf import settings


def jwt_secret() -> Optional[str]:
    s = (getattr(settings, "TI_JWT_SECRET", None) or "").strip()
    if len(s) < 32:
        return None
    return s


def issue_tokens(sub: str) -> Tuple[str, str]:
    """Return (access_jwt, refresh_jwt). Raises ValueError if TI_JWT_SECRET is not configured."""
    secret = jwt_secret()
    if not secret:
        raise ValueError("TI_JWT_SECRET must be set to at least 32 characters.")
    now = int(time.time())
    access_ttl = int(getattr(settings, "TI_ACCESS_TOKEN_TTL_SEC", 900))
    refresh_ttl = int(getattr(settings, "TI_REFRESH_TOKEN_TTL_SEC", 604800))
    access = jwt.encode(
        {
            "sub": sub,
            "typ": "access",
            "iat": now,
            "exp": now + access_ttl,
        },
        secret,
        algorithm="HS256",
    )
    refresh = jwt.encode(
        {
            "sub": sub,
            "typ": "refresh",
            "iat": now,
            "exp": now + refresh_ttl,
        },
        secret,
        algorithm="HS256",
    )
    return access, refresh


def mint_access_token(sub: str) -> str:
    """Issue a new access token only (e.g. after refresh validation)."""
    secret = jwt_secret()
    if not secret:
        raise ValueError("TI_JWT_SECRET must be set to at least 32 characters.")
    now = int(time.time())
    access_ttl = int(getattr(settings, "TI_ACCESS_TOKEN_TTL_SEC", 900))
    return jwt.encode(
        {
            "sub": sub,
            "typ": "access",
            "iat": now,
            "exp": now + access_ttl,
        },
        secret,
        algorithm="HS256",
    )


def verify_access(token: str) -> Optional[dict[str, Any]]:
    secret = jwt_secret()
    if not secret:
        return None
    try:
        payload = jwt.decode(token, secret, algorithms=["HS256"])
    except jwt.PyJWTError:
        return None
    if payload.get("typ") != "access":
        return None
    return payload


def verify_refresh(token: str) -> Optional[dict[str, Any]]:
    secret = jwt_secret()
    if not secret:
        return None
    try:
        payload = jwt.decode(token, secret, algorithms=["HS256"])
    except jwt.PyJWTError:
        return None
    if payload.get("typ") != "refresh":
        return None
    return payload
