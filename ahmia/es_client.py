"""Elasticsearch client factory; optional Tor (SOCKS5) via Requests transport."""
from __future__ import annotations

from django.conf import settings
from elastic_transport import RequestsHttpNode
from elasticsearch import Elasticsearch


def _tor_requests_node_class(proxy_url: str):
    class TorRequestsHttpNode(RequestsHttpNode):
        def __init__(self, config):
            super().__init__(config)
            self.session.proxies = {"http": proxy_url, "https": proxy_url}

    return TorRequestsHttpNode


def build_elasticsearch_client() -> Elasticsearch:
    kwargs = dict(
        hosts=[settings.ELASTICSEARCH_SERVER],
        basic_auth=(settings.ELASTICSEARCH_USERNAME, settings.ELASTICSEARCH_PASSWORD),
        verify_certs=settings.VERIFY_CERT,
        ssl_show_warn=settings.VERIFY_CERT,
        request_timeout=float(settings.ELASTICSEARCH_TIMEOUT),
    )
    if settings.VERIFY_CERT:
        kwargs["ca_certs"] = settings.ELASTICSEARCH_CA_CERTS
    if getattr(settings, "USE_TOR", False):
        proxy = getattr(settings, "TOR_SOCKS_PROXY", "socks5h://127.0.0.1:9050")
        kwargs["node_class"] = _tor_requests_node_class(proxy)
    return Elasticsearch(**kwargs)
