"""Structured vulnerability finding model."""

import hashlib
import time


def _stable_id(parts):
    raw = "|".join(str(part) for part in parts)
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:12]


def make_finding(
    vuln_type,
    parameter,
    payload,
    url,
    *,
    context=None,
    method="GET",
    status="reflected",
    confidence="medium",
    evidence=None,
):
    """Build a serializable finding dict used by reports and progress files."""
    finding_id = _stable_id([vuln_type, parameter, payload, url, method, context])
    return {
        "id": finding_id,
        "type": vuln_type,
        "parameter": parameter,
        "payload": payload,
        "url": url,
        "context": context or "",
        "method": method.upper(),
        "status": status,
        "confidence": confidence,
        "evidence": evidence or {},
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
