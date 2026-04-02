"""OpenRouter chat API for defensive TI summarization."""
from __future__ import annotations

import json
from typing import Optional, Tuple

import requests
from django.conf import settings


OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"


def analyze_intel(text: str, focus: str) -> Tuple[Optional[str], Optional[str]]:
    """
    Returns (assistant_markdown, error_message).
    error_message set on configuration or HTTP failures.
    """
    key = (getattr(settings, "OPENROUTER_API_KEY", None) or "").strip()
    if not key:
        return None, "Configure OPENROUTER_API_KEY in the environment to enable AI analysis."

    model = getattr(settings, "OPENROUTER_MODEL", "openai/gpt-4o-mini")
    timeout = int(getattr(settings, "OPENROUTER_TIMEOUT_SEC", 90))

    system = (
        "You are a defensive cybersecurity analyst assisting with lawful threat intelligence "
        "triage. The user pastes text they are authorized to process (e.g. their own logs, "
        "exports, or research notes). "
        "Do not provide instructions for illegal activity, hacking, or evasion. "
        "Refuse requests for malware development or operational crime guidance. "
        "Structure the answer in Markdown with sections: "
        "## Summary\n## Entities & IOCs\n## Defensive considerations\n## Suggested next steps (defensive)\n"
    )
    user_msg = f"Analysis focus: {focus}\n\n--- Pasted content ---\n{text.strip()}"

    headers = {
        "Authorization": f"Bearer {key}",
        "Content-Type": "application/json",
    }
    referer = (getattr(settings, "OPENROUTER_HTTP_REFERER", None) or "").strip()
    title = (getattr(settings, "OPENROUTER_APP_TITLE", None) or "").strip()
    if referer:
        headers["HTTP-Referer"] = referer
    if title:
        headers["X-OpenRouter-Title"] = title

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
            headers=headers,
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
