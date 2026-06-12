"""Browser-based execution verification for reflected XSS candidates."""

import os
import re

from browser.playwright_engine import BrowserEngine
from config import Config


VERIFY_MARKER = "XSS_SCANNER_VERIFY_TOKEN"


VERIFY_PAYLOADS = {
    "html": [
        f"<script>console.log('{VERIFY_MARKER}')</script>",
        f"<img src=x onerror=\"console.log('{VERIFY_MARKER}')\">",
        f"<svg onload=\"console.log('{VERIFY_MARKER}')\"></svg>",
    ],
    "attribute": [
        f"\" autofocus onfocus=\"console.log('{VERIFY_MARKER}')\" x=\"",
        f"\" onmouseover=\"console.log('{VERIFY_MARKER}')\" x=\"",
    ],
    "javascript": [
        f"\";console.log('{VERIFY_MARKER}');//",
        f"';console.log('{VERIFY_MARKER}');//",
        f"`;console.log('{VERIFY_MARKER}');//",
    ],
}


class BrowserVerificationResult:
    def __init__(self, executed=False, payload=None, evidence=None, error=None):
        self.executed = executed
        self.payload = payload
        self.evidence = evidence or {}
        self.error = error

    def to_dict(self):
        data = {
            "executed": self.executed,
            "verification_payload": self.payload,
            "browser_evidence": self.evidence,
        }
        if self.error:
            data["verification_error"] = str(self.error)
        return data


def _safe_filename(value):
    value = re.sub(r"[^a-zA-Z0-9_.-]+", "_", value)
    return value.strip("_")[:80] or "evidence"


def _save_screenshot(page, finding_hint, payload_index):
    if not Config.SAVE_SCREENSHOTS:
        return None

    evidence_dir = os.path.join(Config.RESULTS_DIR, "evidence")
    os.makedirs(evidence_dir, exist_ok=True)
    filename = f"{_safe_filename(finding_hint)}_{payload_index}.png"
    path = os.path.join(evidence_dir, filename)
    page.screenshot(path=path, full_page=True)
    return path


def verify_url_execution(build_url, context, headless=None, finding_hint="xss"):
    """
    Verify whether a URL injection candidate executes JavaScript in a browser.

    build_url is a callable that receives a payload and returns the test URL.
    """
    if not Config.ENABLE_BROWSER or not Config.ENABLE_VERIFY:
        return BrowserVerificationResult(error="browser verification disabled")

    payloads = VERIFY_PAYLOADS.get(context) or VERIFY_PAYLOADS["html"]
    headless = Config.HEADLESS if headless is None else headless

    try:
        with BrowserEngine(headless=headless) as engine:
            page = engine.page
            events = []

            def handle_dialog(dialog):
                events.append({"type": "dialog", "message": dialog.message})
                dialog.dismiss()

            page.on("dialog", handle_dialog)

            for index, payload in enumerate(payloads, start=1):
                test_url = build_url(payload)
                engine.clear_logs()
                events.clear()

                try:
                    engine.goto(test_url, timeout=Config.BROWSER_WAIT_TIMEOUT)
                    page.wait_for_timeout(Config.VERIFY_WAIT_MS)
                except Exception as exc:
                    last_error = exc
                else:
                    last_error = None

                console_hits = [
                    message for message in engine.console_messages if VERIFY_MARKER in message
                ]
                if console_hits or events:
                    screenshot_path = _save_screenshot(page, finding_hint, index)
                    return BrowserVerificationResult(
                        executed=True,
                        payload=payload,
                        evidence={
                            "url": test_url,
                            "console_messages": console_hits,
                            "dialog_events": events,
                            "screenshot": screenshot_path,
                        },
                    )

            return BrowserVerificationResult(error=last_error)
    except Exception as exc:
        return BrowserVerificationResult(error=exc)
