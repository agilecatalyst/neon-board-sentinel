"""Closed-loop HTTP/JSON bridge to Maestro'D ThreatModeling (Layer 1 <-> Layer 5)."""

from __future__ import annotations

from typing import Any, Dict, List

import httpx

from sentinel.models import ProposedThreat
from sentinel.safety import validate_endpoint_url


def list_maestro_models(maestro_api_url: str, *, timeout: float = 5.0) -> List[Dict[str, Any]]:
    base = validate_endpoint_url(maestro_api_url)
    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        resp = client.get(f"{base}/threat-designer/all")
        resp.raise_for_status()
        return list(resp.json().get("items") or [])


def fetch_maestro_threat_model(
    maestro_api_url: str,
    model_id: str,
    *,
    timeout: float = 10.0,
) -> Dict[str, Any]:
    base = validate_endpoint_url(maestro_api_url)
    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        resp = client.get(f"{base}/threat-designer/{model_id}/export/json")
        resp.raise_for_status()
        return dict(resp.json())


def sync_threat_to_maestro(
    maestro_api_url: str,
    model_id: str,
    threat: ProposedThreat,
    *,
    timeout: float = 10.0,
) -> Dict[str, Any]:
    """Push a human-approved runtime finding back into Maestro'D ThreatModeling."""
    base = validate_endpoint_url(maestro_api_url)
    payload = {
        "op": "add",
        "threats": [threat.model_dump()],
    }
    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        resp = client.patch(f"{base}/threat-designer/{model_id}/threats", json=payload)
        resp.raise_for_status()
        return dict(resp.json())
