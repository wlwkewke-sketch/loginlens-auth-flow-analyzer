"""An over-long integer literal must surface as JSONDecodeError, not a bare ValueError.

``json`` raises a plain ValueError (not JSONDecodeError) when an integer literal is
longer than ``sys.get_int_max_str_digits()``; callers that handle malformed JSON by
catching JSONDecodeError would crash on such a file instead of reporting it.
"""

import io
import json
import sys

import pytest

from loginlens import _safe_json

LIMIT = sys.get_int_max_str_digits()
LONG = "1" * 5000

pytestmark = pytest.mark.skipif(
    not 0 < LIMIT < len(LONG), reason="integer string conversion limit disabled or raised"
)


@pytest.mark.parametrize("doc", ['{"n": ' + LONG + "}", "[" + LONG + "]", "-" + LONG])
def test_overlong_integer_is_a_decode_error(doc):
    with pytest.raises(json.JSONDecodeError, match="integer literal longer than"):
        _safe_json.loads(doc)
    with pytest.raises(json.JSONDecodeError):
        _safe_json.loads(doc.encode("utf-8"))
    with pytest.raises(json.JSONDecodeError):
        _safe_json.load(io.StringIO(doc))


def test_decode_error_points_at_the_number():
    with pytest.raises(json.JSONDecodeError) as info:
        _safe_json.loads('{"a": 1,\n "n": ' + LONG + "}")
    assert (info.value.lineno, info.value.colno) == (2, 7)


def test_ordinary_documents_still_decode():
    assert _safe_json.loads('{"n": 12345, "x": [1.5, null]}') == {"n": 12345, "x": [1.5, None]}
    assert _safe_json.load(io.StringIO("[" + "9" * 100 + "]")) == [int("9" * 100)]
