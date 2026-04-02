"""Network-facing hardening: reject unexpected HTTP methods used in probing."""
from django.conf import settings
from django.http import HttpResponseNotAllowed


_DISALLOWED_METHODS = frozenset({"TRACE", "TRACK", "CONNECT"})


class ZkHardeningMiddleware:
    """
    Zero-knowledge *privacy posture* hardening: minimize browser capability exposure
    (Permissions-Policy, optional CORP). Reduces fingerprinting surface; this is not
    a cryptographic ZK proof system — integrate dedicated crypto services if you need those.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        if not getattr(settings, "ZK_HARDENING", True):
            return response

        # Disable powerful features by default (empty allowlist = deny).
        response.headers.setdefault(
            "Permissions-Policy",
            getattr(settings, "ZK_PERMISSIONS_POLICY", "")
            or (
                "accelerometer=(), camera=(), display-capture=(), geolocation=(), "
                "gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=(), "
                "web-share=(), interest-cohort=(), browsing-topics=()"
            ),
        )

        corp = getattr(settings, "ZK_CORP_HEADER", None)
        if corp:
            response.setdefault("Cross-Origin-Resource-Policy", corp)

        return response


class DisallowUnwantedHttpMethodsMiddleware:
    """Block TRACE/TRACK/CONNECT at the app layer (complement nginx/firewall rules)."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.method in _DISALLOWED_METHODS:
            return HttpResponseNotAllowed(["GET", "HEAD", "POST", "OPTIONS"])
        return self.get_response(request)
