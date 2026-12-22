"""Authenticate JSON documents with HMAC-SHA256.

A valid tag proves that the document was written by someone who has the key, and has
not changed since. It does not hide the content.
"""

import hashlib
import hmac
import json
from dataclasses import dataclass, field
from typing import Any

from src.core.files import check_keys, check_sha256

ALGORITHM = "HMAC-SHA256"
FIELD = "authentication"

# What is signed is part of the signature, so that one kind of document can never be
# presented as another.
BASELINE = "FIMS baseline"
VERIFICATION = "FIMS verification"


class AuthenticationError(Exception):
    """The document was not written with this key, or has changed since."""


@dataclass(frozen=True)
class SigningKey:
    key_id: str
    created_at: str
    # Never shown, even if the object ends up in an error message or a log.
    secret: bytes = field(repr=False)


def sign(document: dict[str, Any], key: SigningKey, purpose: str) -> dict[str, Any]:
    """Return the document with its authentication added."""
    tag = _tag(document, key, purpose)
    return {**document, FIELD: {"algorithm": ALGORITHM, "key_id": key.key_id, "tag": tag}}


def authenticate(document: Any, key: SigningKey, purpose: str) -> dict[str, Any]:
    """Return the document without its authentication, after checking it."""
    if not isinstance(document, dict) or FIELD not in document:
        raise AuthenticationError("it is not authenticated")
    content = {name: value for name, value in document.items() if name != FIELD}
    authentication = document[FIELD]
    try:
        check_keys(authentication, {"algorithm", "key_id", "tag"}, FIELD)
        check_sha256(authentication["tag"], "tag")
        expected = _tag(content, key, purpose)
    except (ValueError, RecursionError) as exc:
        raise AuthenticationError(f"its authentication is malformed: {exc}") from exc
    if authentication["algorithm"] != ALGORITHM or authentication["key_id"] != key.key_id:
        raise AuthenticationError("it was not written with the current key")
    if not hmac.compare_digest(expected, authentication["tag"]):
        raise AuthenticationError("its content does not match its authentication tag")
    return content


def _tag(content: dict[str, Any], key: SigningKey, purpose: str) -> str:
    # One fixed representation, so that only the values matter and not the layout.
    text = json.dumps(content, sort_keys=True, separators=(",", ":"))
    return hmac.new(key.secret, f"{purpose}\n{text}".encode("ascii"), hashlib.sha256).hexdigest()
