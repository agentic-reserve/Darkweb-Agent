"""OpenRouter chat for capability-scoped defensive synthesis (paste-only)."""
from __future__ import annotations

import json
from typing import Optional, Tuple

import requests
from django.conf import settings

from ahmia.threat_intel.client import OPENROUTER_URL

from .capabilities import CAPABILITIES


def _headers() -> dict[str, str]:
    key = (getattr(settings, "OPENROUTER_API_KEY", None) or "").strip()
    headers: dict[str, str] = {
        "Authorization": f"Bearer {key}",
        "Content-Type": "application/json",
    }
    referer = (getattr(settings, "OPENROUTER_HTTP_REFERER", None) or "").strip()
    title = (getattr(settings, "OPENROUTER_APP_TITLE", None) or "").strip()
    if referer:
        headers["HTTP-Referer"] = referer
    if title:
        headers["X-OpenRouter-Title"] = title
    return headers


def analyze_capability(code: str, query: str) -> Tuple[Optional[str], Optional[str]]:
    """
    Returns (assistant_markdown, error_message).
    Uses OpenRouter to produce defensive analysis for the given capability and user query/paste.
    """
    key = (getattr(settings, "OPENROUTER_API_KEY", None) or "").strip()
    if not key:
        return None, "Configure OPENROUTER_API_KEY to enable AI synthesis for this capability."

    meta = CAPABILITIES.get(code)
    if not meta:
        return None, f"Unknown capability code: {code}"

    model = getattr(settings, "OPENROUTER_MODEL", "openai/gpt-4o-mini")
    timeout = int(getattr(settings, "OPENROUTER_TIMEOUT_SEC", 90))

    system = (
        "You are a defensive cybersecurity analyst. The user operates a lawful threat-intelligence "
        "workflow. They may paste indicators, redacted samples, or notes they are authorized to process.\n"
        "Do not provide instructions for illegal activity, hacking, stalking, or evasion. "
        "Refuse malware development, credential stuffing operational guidance, or harassment.\n"
        f"Capability module: {meta['name']} ({code}). Context: {meta['description']}\n"
        "This deployment does not automatically query external breach databases, Telegram, or dark web "
        "indexes unless the operator has integrated licensed APIs — treat the user's text as the sole input.\n"
        "Respond in Markdown with sections:\n"
        "## Summary\n## Relevant defensive notes\n## IOC / entity extraction (if applicable)\n"
        "## Integration hints (what a SOC would wire next)\n## Limitations\n"
    )
    user_msg = f"--- Analyst input ---\n{query.strip()}"

    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user_msg},
        ],
    }

    try:
        r = requests.post(
            OPENROUTER_URL,
            headers=_headers(),
            data=json.dumps(payload),
            timeout=timeout,
        )
    except requests.RequestException as exc:
        return None, f"Network error calling OpenRouter: {exc}"

    if r.status_code != 200:
        try:
            detail = r.json()
        except json.JSONDecodeError:
            detail = r.text[:500]
        return None, f"OpenRouter error ({r.status_code}): {detail}"

    try:
        data = r.json()
        content = data["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError) as exc:
        return None, f"Unexpected API response: {exc}"

    return content, None
