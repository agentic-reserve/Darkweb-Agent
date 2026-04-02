"""Validate TI API client credentials from environment."""
from __future__ import annotations

from django.conf import settings


def validate_client_credentials(client_id: str, client_secret: str) -> bool:
    cid = (client_id or "").strip()
    csec = (client_secret or "").strip()
    if not cid or not csec:
        return False
    primary_id = (getattr(settings, "TI_CLIENT_ID", None) or "").strip()
    primary_secret = (getattr(settings, "TI_CLIENT_SECRET", None) or "").strip()
    if primary_id and primary_id == cid and primary_secret == csec:
        return True
    extra = (getattr(settings, "TI_CLIENT_CREDENTIALS", None) or "").strip()
    for part in extra.split(","):
        part = part.strip()
        if ":" not in part:
            continue
        eid, _, esec = part.partition(":")
        if eid.strip() == cid and esec.strip() == csec:
            return True
    return False
