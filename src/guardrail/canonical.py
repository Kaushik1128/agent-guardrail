"""One byte representation per JSON value, used for comparing and hashing."""

import hashlib
import json
from typing import Any


def canonical_json(value: Any) -> str:
    """Serialise deterministically. Raises ValueError for NaN and infinity."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
