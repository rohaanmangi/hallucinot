"""Best-effort redaction for sensitive values in analyzer-produced text."""

import re

REDACTED = "[redacted credential]"

_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
_URL_CREDENTIALS = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^:/@\s]+:[^@\s/]+@")
_CREDENTIAL_KEY = (
    r"(?:[A-Za-z0-9]+[_-])*(?:api[_-]?key|access[_-]?token|auth[_-]?token|"
    r"client[_-]?secret|secret(?:[_-]?key)?|password|passwd|pwd|credential|"
    r"authorization|token)(?:[_-][A-Za-z0-9]+)*"
)
_QUOTED_ASSIGNMENT = re.compile(
    rf"(?i)(?P<prefix>\b{_CREDENTIAL_KEY}\b\s*[:=]\s*)(?P<quote>['\"])(?P<value>.*?)(?P=quote)"
)
_UNQUOTED_ASSIGNMENT = re.compile(
    rf"(?i)(?P<prefix>\b{_CREDENTIAL_KEY}\b\s*[:=]\s*)"
    r"(?P<value>(?!(?:true|false|none)\b)[A-Za-z0-9_~+/-]{4,}={0,2})"
    r"(?=\s*(?:[,;#\r\n]|$))"
)
_AUTH_HEADER = re.compile(r"(?i)(\b(?:proxy-)?authorization\s*:\s*)(bearer|basic)\s+[^\s,;]+")
_BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{12,}={0,2}")
_VENDOR_TOKEN = re.compile(
    r"(?i)\b(?:"
    r"sk-[A-Za-z0-9_-]{16,}|"
    r"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|"
    r"AIza[0-9A-Za-z_-]{30,}|"
    r"xox[baprs]-[A-Za-z0-9-]{20,}|"
    r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|"
    r"hf_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{20,}|"
    r"npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|"
    r"ya29\.[A-Za-z0-9._-]{20,}|"
    r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    r")\b"
)
_SYNTHETIC_TOKEN = re.compile(r"(?i)\bsynthetic[-_]?[A-Za-z0-9_-]{12,}")


def redact_sensitive_text(value: str) -> str:
    """Redact recognizable credentials while retaining surrounding context.

    This is a defensive output filter, not a complete secret scanner. It preserves line
    breaks inside PEM blocks so source locations remain stable.
    """

    def redact_pem(match: re.Match[str]) -> str:
        line_endings = re.findall(r"\r\n|\r|\n", match.group(0))
        return REDACTED + "".join(line_endings)

    value = _PRIVATE_KEY.sub(redact_pem, value)
    value = _URL_CREDENTIALS.sub(r"\1" + REDACTED + "@", value)
    value = _QUOTED_ASSIGNMENT.sub(
        lambda match: (
            match.group("prefix") + match.group("quote") + REDACTED + match.group("quote")
        ),
        value,
    )
    value = _UNQUOTED_ASSIGNMENT.sub(lambda match: match.group("prefix") + REDACTED, value)
    value = _AUTH_HEADER.sub(lambda match: match.group(1) + match.group(2) + " " + REDACTED, value)
    value = _BEARER.sub("Bearer " + REDACTED, value)
    value = _VENDOR_TOKEN.sub(REDACTED, value)
    value = _SYNTHETIC_TOKEN.sub(REDACTED, value)
    return value
