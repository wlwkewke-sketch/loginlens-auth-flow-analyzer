"""JSON decoding with a nesting limit that does not depend on the platform.

CPython's C decoder gives up on deeply nested input at a depth that varies by
operating system and Python version (roughly 1-4k levels on Windows, 8-10k on
Linux with 3.12+). Code that relies on ``RecursionError`` to reject hostile
input therefore takes different paths on different machines. These wrappers
make the limit explicit: anything nested deeper than ``MAX_DEPTH`` raises
``RecursionError`` right where the document is decoded, everywhere.

They also report an integer literal longer than ``sys.get_int_max_str_digits()``
(4300 digits by default) as ``json.JSONDecodeError``. ``json`` raises a plain
``ValueError`` for it, which callers that handle malformed JSON by catching
``JSONDecodeError`` would otherwise let escape as a traceback.
"""

from __future__ import annotations

import json
import re
import sys
from typing import IO, Any

MAX_DEPTH = 512


def check_depth(value: Any, limit: int = MAX_DEPTH) -> Any:
    """Return ``value`` unchanged, or raise RecursionError if it nests too deep."""
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, dict):
            children = node.values()
        elif isinstance(node, list):
            children = node
        else:
            continue
        if depth > limit:
            raise RecursionError(f"JSON nested deeper than {limit} levels")
        stack.extend((child, depth + 1) for child in children)
    return value


def _long_integer_error(s: str | bytes | bytearray) -> json.JSONDecodeError:
    doc = s if isinstance(s, str) else bytes(s).decode("utf-8", "replace")
    limit = sys.get_int_max_str_digits()
    match = next((m for m in re.finditer(r"[0-9]+", doc) if len(m.group()) > limit), None)
    return json.JSONDecodeError(
        f"integer literal longer than {limit} digits", doc, match.start() if match else 0
    )


def loads(s: str | bytes | bytearray, **kwargs: Any) -> Any:
    try:
        value = json.loads(s, **kwargs)
    except ValueError as exc:
        if type(exc) is ValueError and "integer string conversion" in str(exc):
            raise _long_integer_error(s) from exc
        raise
    return check_depth(value)


def load(fp: IO[Any], **kwargs: Any) -> Any:
    return loads(fp.read(), **kwargs)
