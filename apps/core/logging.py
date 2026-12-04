import json
import logging
import re
from datetime import UTC, datetime
from typing import Any

from apps.core.context import request_id_context

SENSITIVE_VALUE_PATTERN = re.compile(
    r"(?i)(password|passwd|secret|token|authorization|private[_-]?key|assertion)"
    r"([\s=:]+)([^\s,;]+)"
)
BEARER_PATTERN = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*")
SAML_VALUE_PATTERN = re.compile(
    "("
    + "|".join(
        "".join(f"(?:{char}|%{ord(char.lower()):02x}|%{ord(char.upper()):02x})" for char in name)
        for name in ("SAMLRequest", "SAMLResponse", "RelayState", "Signature")
    )
    + r")([\s=:]+)([^\s&;\"']+)",
    re.IGNORECASE,
)


def redact(value: str) -> str:
    value = BEARER_PATTERN.sub("Bearer [REDACTED]", value)
    value = SAML_VALUE_PATTERN.sub(r"\1\2[REDACTED]", value)
    return SENSITIVE_VALUE_PATTERN.sub(r"\1\2[REDACTED]", value)


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact(record.getMessage())
        record.args = ()
        return True


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        document: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact(record.getMessage()),
            "request_id": request_id_context.get(),
        }
        exception_type = getattr(record, "exception_type", None)
        if exception_type:
            document["exception_type"] = str(exception_type)
        return json.dumps(document, separators=(",", ":"), default=str)
