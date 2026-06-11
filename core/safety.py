"""Production safety guardrails for authorized scans."""

from dataclasses import dataclass, field
from fnmatch import fnmatch
from threading import Lock
from urllib.parse import urlparse


DEFAULT_DANGEROUS_KEYWORDS = [
    "logout",
    "delete",
    "remove",
    "destroy",
    "drop",
    "truncate",
    "pay",
    "payment",
    "checkout",
    "purchase",
    "order",
    "transfer",
    "withdraw",
    "refund",
    "password",
    "passwd",
    "reset",
    "2fa",
    "mfa",
    "email",
    "send",
    "sms",
    "invite",
    "admin",
]


READ_ONLY_METHODS = {"get", "head", "options"}


@dataclass
class SafetyDecision:
    allowed: bool
    reason: str = ""


@dataclass
class SafetyPolicy:
    target_url: str
    production_mode: bool = False
    allowed_hosts: list[str] = field(default_factory=list)
    include_paths: list[str] = field(default_factory=list)
    exclude_paths: list[str] = field(default_factory=list)
    dangerous_keywords: list[str] = field(default_factory=lambda: list(DEFAULT_DANGEROUS_KEYWORDS))
    read_only: bool = True
    request_budget: int = 500

    def __post_init__(self):
        parsed = urlparse(self.target_url)
        host = parsed.netloc.lower()
        if not self.allowed_hosts:
            self.allowed_hosts = [host]
        self.allowed_hosts = [item.lower() for item in self.allowed_hosts]
        self.include_paths = self.include_paths or ["*"]

    def as_dict(self):
        return {
            "production_mode": self.production_mode,
            "allowed_hosts": self.allowed_hosts,
            "include_paths": self.include_paths,
            "exclude_paths": self.exclude_paths,
            "dangerous_keywords": self.dangerous_keywords,
            "read_only": self.read_only,
            "request_budget": self.request_budget,
        }


class SafetyController:
    def __init__(self, policy: SafetyPolicy):
        self.policy = policy
        self.lock = Lock()
        self.requests_used = 0
        self.skipped = {}

    def _record_skip(self, reason):
        with self.lock:
            self.skipped[reason] = self.skipped.get(reason, 0) + 1

    def _path_matches(self, path, patterns):
        normalized = path or "/"
        return any(fnmatch(normalized, pattern) for pattern in patterns)

    def _has_dangerous_keyword(self, value):
        lower_value = value.lower()
        return any(keyword in lower_value for keyword in self.policy.dangerous_keywords)

    def check_url(self, url, *, for_mutation=False):
        parsed = urlparse(url)
        host = parsed.netloc.lower()
        path = parsed.path or "/"
        full_path = path + (("?" + parsed.query) if parsed.query else "")

        if host not in self.policy.allowed_hosts:
            return self._deny("host_not_allowed")
        if not self._path_matches(path, self.policy.include_paths):
            return self._deny("path_not_included")
        if self.policy.exclude_paths and self._path_matches(path, self.policy.exclude_paths):
            return self._deny("path_excluded")
        if self.policy.production_mode and self._has_dangerous_keyword(full_path):
            return self._deny("dangerous_url_keyword")
        if for_mutation and self.policy.read_only:
            return self._deny("read_only_blocks_mutation")
        return SafetyDecision(True)

    def check_form(self, form):
        action = form.get("action", "")
        method = form.get("method", "get").lower()
        inputs = form.get("inputs", [])

        decision = self.check_url(action, for_mutation=method not in READ_ONLY_METHODS)
        if not decision.allowed:
            return decision
        if self.policy.production_mode and method not in READ_ONLY_METHODS and self.policy.read_only:
            return self._deny("read_only_blocks_form")
        if self.policy.production_mode and self._has_dangerous_keyword(" ".join(inputs)):
            return self._deny("dangerous_form_field")
        return SafetyDecision(True)

    def consume_request(self, count=1):
        with self.lock:
            if self.requests_used + count > self.policy.request_budget:
                self.skipped["request_budget_exceeded"] = self.skipped.get("request_budget_exceeded", 0) + 1
                return False
            self.requests_used += count
            return True

    def _deny(self, reason):
        self._record_skip(reason)
        return SafetyDecision(False, reason)

    def summary(self):
        return {
            "policy": self.policy.as_dict(),
            "requests_used": self.requests_used,
            "skipped": dict(sorted(self.skipped.items())),
        }
