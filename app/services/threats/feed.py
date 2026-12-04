"""Read a configured threat-intelligence feed and return normalized matches."""
import json
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen

from flask import current_app

from app.common.errors import ApiError
from app.common.validation import require_choice
from app.services.threats.models import THREAT_SEVERITIES

MAX_BYTES = 64 * 1024


def lookup(indicator_type, indicator, normalize):
    url = current_app.config.get("THREAT_FEED_URL")
    try:
        if url:
            if not url.startswith(("https://", "http://")):
                raise ValueError("Invalid feed configuration")
            with urlopen(url, timeout=2) as response:
                raw = response.read(MAX_BYTES + 1)
        else:
            raw = Path(__file__).with_name("mock_feed.json").read_bytes()
        if len(raw) > MAX_BYTES:
            raise ValueError("Feed exceeds size limit")
        entries = json.loads(raw)["indicators"]
        if not isinstance(entries, list):
            raise ValueError("Expected list")
        matches = []
        for item in entries:
            if item["type"] == indicator_type and normalize(indicator_type, item["value"]) == indicator:
                matches.append({"type": indicator_type, "value": indicator, "severity":
                                require_choice(item["severity"], "severity", THREAT_SEVERITIES)})
    except (OSError, URLError, ValueError, KeyError, TypeError, ApiError) as exc:
        current_app.logger.warning("Threat feed failure (%s)", type(exc).__name__)
        raise ApiError("Threat-intelligence feed temporarily unavailable", 503, {"Retry-After": "2"}) from exc
    return {"source": "configured HTTP feed" if url else "EECE 435L mock feed", "matches": matches}
