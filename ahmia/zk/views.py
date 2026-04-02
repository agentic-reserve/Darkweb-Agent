"""HTTP API for Groth16 proof verification."""
from __future__ import annotations

import json
from pathlib import Path

from django.conf import settings
from django.http import Http404, JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

from .groth16_snarkjs import verify_groth16


def _resolve_vk_path() -> Path:
    raw = (getattr(settings, "ZK_GROTH16_VK_PATH", "") or "").strip()
    p = Path(raw)
    if not raw:
        return p
    if not p.is_absolute():
        # Bare filename (e.g. verification_key.json) lives under ZK_ARTIFACTS_DIR
        if p.parent == Path("."):
            p = Path(getattr(settings, "ZK_ARTIFACTS_DIR", ".")) / p.name
        else:
            p = Path(getattr(settings, "BASE_DIR", ".")) / p
    return p.resolve()


def _vk_path_allowed(vk: Path) -> bool:
    base = getattr(settings, "ZK_ARTIFACTS_DIR", None)
    if not base:
        return False
    base = Path(base).resolve()
    try:
        vk.resolve().relative_to(base)
        return True
    except ValueError:
        return False


@csrf_exempt
@require_POST
def groth16_verify(request):
    """
    POST JSON body:
      { "proof": <snarkjs proof object>, "publicSignals": [ ... ] }
    or "public_signals".

    Header: Authorization: Bearer <ZK_VERIFY_API_TOKEN>

    Disabled unless ZK_PROOF_VERIFY_ENABLED=true and VK path is under ZK_ARTIFACTS_DIR.
    """
    if not getattr(settings, "ZK_PROOF_VERIFY_ENABLED", False):
        raise Http404

    token = getattr(settings, "ZK_VERIFY_API_TOKEN", "") or ""
    if not token:
        return JsonResponse(
            {"valid": False, "error": "ZK_VERIFY_API_TOKEN is not configured"},
            status=503,
        )

    auth = request.headers.get("Authorization") or ""
    if not auth.startswith("Bearer ") or auth[7:] != token:
        return JsonResponse({"valid": False, "error": "unauthorized"}, status=401)

    vk = _resolve_vk_path()
    if not str(vk) or not _vk_path_allowed(vk):
        return JsonResponse(
            {"valid": False, "error": "ZK_GROTH16_VK_PATH must be under ZK_ARTIFACTS_DIR"},
            status=503,
        )

    max_bytes = getattr(settings, "ZK_VERIFY_MAX_BODY_BYTES", 262144)
    if len(request.body) > max_bytes:
        return JsonResponse({"valid": False, "error": "payload too large"}, status=413)

    try:
        body = json.loads(request.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return JsonResponse({"valid": False, "error": "invalid JSON"}, status=400)

    proof = body.get("proof")
    public_signals = body.get("publicSignals")
    if public_signals is None:
        public_signals = body.get("public_signals")

    if not isinstance(proof, dict) or not isinstance(public_signals, list):
        return JsonResponse(
            {"valid": False, "error": "expected proof object and publicSignals array"},
            status=400,
        )

    ok, msg = verify_groth16(
        snarkjs_bin=getattr(settings, "ZK_SNARKJS_BIN", "snarkjs"),
        vk_path=vk,
        proof=proof,
        public_signals=public_signals,
        timeout_sec=float(getattr(settings, "ZK_VERIFY_TIMEOUT_SEC", 15)),
    )
    # 200 + valid:false means "proof checked, does not verify" (not a client error).
    return JsonResponse({"valid": ok, "detail": msg}, status=200)
