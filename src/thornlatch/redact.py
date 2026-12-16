"""Secret detection and masking. Nothing leaves this module unmasked."""

from __future__ import annotations

import re

SECRET_KEY = re.compile(r"(api[_-]?key|token|secret|passw(or)?d|authorization|credential|bearer|private[_-]?key)", re.I)

SECRET_VALUE = re.compile(
    r"^(sk-[A-Za-z0-9_-]{16,}"  # OpenAI / Anthropic style
    r"|gh[pousr]_[A-Za-z0-9]{20,}"  # GitHub
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"  # Slack
    r"|AKIA[0-9A-Z]{16}"  # AWS access key id
    r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,})$"  # JWT
)

# ${VAR}, $VAR, ${env:VAR}, ${input:id}: a pointer to a secret held elsewhere, which is the safe way.
REFERENCE = re.compile(r"\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*")
PLACEHOLDER = re.compile(r"^(<.*>|your[-_ ].*|x{3,}|\*{3,}|changeme|\.\.\.)$", re.I)
SCHEME_PREFIX = re.compile(r"^(bearer|basic|token)\s+", re.I)


def is_reference_only(value: str) -> bool:
    """True when the value is nothing but pointers to secrets held elsewhere (e.g. 'Bearer ${TOKEN}')."""
    stripped = REFERENCE.sub("", SCHEME_PREFIX.sub("", value.strip())).strip()
    return stripped == "" and bool(REFERENCE.search(value))


def looks_like_literal_secret(key: str, value: str) -> bool:
    """A value that is probably a real credential written straight into the file."""
    value = str(value).strip()
    bare = SCHEME_PREFIX.sub("", value)
    if not bare or is_reference_only(value) or PLACEHOLDER.match(bare):
        return False
    if SECRET_VALUE.match(bare):
        return True
    return bool(SECRET_KEY.search(key)) and len(bare) >= 8


def mask(value: str) -> str:
    """Describe a value without revealing it."""
    value = SCHEME_PREFIX.sub("", str(value).strip())  # "Bearer abc…" is described by the part after the scheme
    if len(value) >= 12:
        return f"{value[:3]}… ({len(value)} characters)"
    return f"({len(value)} characters)"
