"""Tolerant HAR reader.

Parses the subset of HAR 1.2 this tool needs: request line, headers,
cookies, post data, status, redirect target, and response body text.
Anything missing or malformed in one entry marks that entry malformed;
the rest of the file still parses. File-level problems (not JSON, no
``log.entries``) raise :class:`HarFormatError`.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from loginlens import _safe_json as safe_json


class HarFormatError(ValueError):
    """The file is not a readable HAR document at all."""


def fingerprint(value: str) -> str:
    """Short stable fingerprint of a secret value. Never reversible output."""
    if value == "":
        return "EMPTY"
    return hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()[:12]


def body_fingerprint(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:12]


def authorization_fingerprint(value: str) -> str:
    """Fingerprint an Authorization value, ignoring scheme case/spacing.

    The auth scheme is case-insensitive and receivers collapse the
    whitespace after it, so ``Bearer X``, ``bearer X`` and ``BEARER  X``
    are the same credential. The credential itself stays case-sensitive.
    """
    normalized = re.sub(r"\s+", " ", value.strip())
    scheme, separator, rest = normalized.partition(" ")
    if separator and re.fullmatch(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+", scheme):
        normalized = f"{scheme.lower()} {rest.strip()}"
    return fingerprint(normalized)


def _has_unpaired_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(char) <= 0xDFFF for char in text)


def _has_control_characters(text: str) -> bool:
    return any(ord(char) < 32 or ord(char) == 127 for char in text)


def parse_timestamp(raw: object) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    try:
        return parsed.astimezone(UTC)
    except (OverflowError, ValueError):
        return None


@dataclass
class SetCookie:
    name: str
    value: str
    attrs: dict[str, str] = field(default_factory=dict)  # lower-case attr name -> value or ""

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.value)

    def is_cleared(self, entry_time: datetime | None) -> bool:
        if self.value == "":
            return True
        max_age = self.attrs.get("max-age", self.attrs.get("maxage", ""))
        try:
            if int(float(max_age.strip())) <= 0:
                return True
        except (ValueError, OverflowError):
            pass
        expires_raw = self.attrs.get("expires", "")
        if expires_raw:
            expires = parse_timestamp(expires_raw)
            if expires is None:
                expires = _parse_http_date(expires_raw)
            if expires is not None and entry_time is not None and expires <= entry_time:
                return True
        return False


def _parse_http_date(raw: str) -> datetime | None:
    text = raw.strip()
    for fmt in (
        "%a, %d %b %Y %H:%M:%S GMT",
        "%A, %d-%b-%y %H:%M:%S GMT",
        "%a %b %d %H:%M:%S %Y",
    ):
        try:
            parsed = datetime.strptime(text, fmt)
        except ValueError:
            continue
        return parsed.replace(tzinfo=UTC)
    try:
        parsed = parsedate_to_datetime(text)
    except (TypeError, ValueError, OverflowError):
        return None
    if parsed is None:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    try:
        return parsed.astimezone(UTC)
    except (OverflowError, ValueError):
        return None


def _split_cookie_line(line: str) -> list[str]:
    parts: list[str] = []
    start = 0
    in_quotes = False
    i = 0
    while i < len(line):
        char = line[i]
        if char == '"' and (i == 0 or line[i - 1] != "\\"):
            in_quotes = not in_quotes
        elif char == "," and not in_quotes:
            rest = line[i + 1 :].lstrip()
            # New cookie: token followed by '=' before any ';' or ','.
            # The trap: "Expires=Wed, 21 Oct 2015 ..." has a comma whose
            # continuation ("21 Oct ...") has no '=' right after the token.
            if re.match(r"[^=;,\s]+=", rest) and not re.match(
                r"\d{1,2}\s+\w{3}\s+\d{4}", rest
            ):
                parts.append(line[start:i].strip())
                start = i + 1
        i += 1
    parts.append(line[start:].strip())
    return [part for part in parts if part]


def split_set_cookie_header(value: str) -> list[str]:
    """Split a combined Set-Cookie header value into individual cookies.

    Exporters combine repeated Set-Cookie headers in different ways: as
    separate header entries, comma-joined into one value, or (Firefox)
    newline-joined into one value. Handle all three. Commas inside a
    quoted cookie value or an ``Expires=`` date are not separators.
    """
    parts: list[str] = []
    for line in re.split(r"\r\n|\r|\n", value):
        if line.strip():
            parts.extend(_split_cookie_line(line.strip()))
    return parts


def _split_outside_quotes(value: str, separator: str) -> list[str]:
    parts: list[str] = []
    start = 0
    in_quotes = False
    index = 0
    while index < len(value):
        char = value[index]
        if in_quotes and char == "\\":
            index += 2
            continue
        if char == '"':
            in_quotes = not in_quotes
        elif char == separator and not in_quotes:
            parts.append(value[start:index])
            start = index + 1
        index += 1
    parts.append(value[start:])
    return parts


def parse_set_cookie(value: str) -> SetCookie | None:
    segments = _split_outside_quotes(value, ";")
    first = segments[0].strip()
    if "=" not in first:
        return None
    name, _, raw_value = first.partition("=")
    name = name.strip()
    if not name:
        return None
    cookie_value = raw_value.strip()
    if len(cookie_value) >= 2 and cookie_value[0] == '"' and cookie_value[-1] == '"':
        cookie_value = cookie_value[1:-1]
    attrs: dict[str, str] = {}
    for segment in segments[1:]:
        segment = segment.strip()
        if not segment:
            continue
        if "=" in segment:
            key, _, attr_value = segment.partition("=")
            attrs[key.strip().lower()] = attr_value.strip()
        else:
            attrs[segment.lower()] = ""
    return SetCookie(name=name, value=cookie_value, attrs=attrs)


def parse_cookie_header(value: str) -> list[tuple[str, str]]:
    cookies: list[tuple[str, str]] = []
    for part in _split_outside_quotes(value, ";"):
        part = part.strip()
        if "=" not in part:
            continue
        name, _, raw = part.partition("=")
        name = name.strip()
        raw = raw.strip()
        if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
            raw = raw[1:-1]
        if name:
            cookies.append((name, raw))
    return cookies


def _scalar_text(value: object) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return str(value)
    return None


def _header_pairs(headers: object) -> list[tuple[str, str]]:
    """(name, value) pairs from the header shapes exporters actually emit.

    HAR 1.2 says a list of ``{name, value}`` objects. Some exporters seen
    in the wild use a plain mapping or ``[name, value]`` pairs instead;
    accept those rather than silently dropping every header.
    """
    pairs: list[tuple[str, str]] = []
    if isinstance(headers, dict):
        for hname, hvalue in headers.items():
            if not isinstance(hname, str):
                continue
            if isinstance(hvalue, (list, tuple)):
                for item in hvalue:
                    text = _scalar_text(item)
                    if text is not None:
                        pairs.append((hname, text))
            else:
                text = _scalar_text(hvalue)
                if text is not None:
                    pairs.append((hname, text))
        return pairs
    if not isinstance(headers, (list, tuple)):
        return pairs
    for header in headers:
        if isinstance(header, dict):
            lowered = {str(k).lower(): v for k, v in header.items()}
            hname = _scalar_text(lowered.get("name"))
            hvalue = _scalar_text(lowered.get("value"))
            if hname is not None and hvalue is not None:
                pairs.append((hname, hvalue))
        elif isinstance(header, (list, tuple)) and len(header) >= 2:
            hname = _scalar_text(header[0])
            hvalue = _scalar_text(header[1])
            if hname is not None and hvalue is not None:
                pairs.append((hname, hvalue))
    return pairs


def header_values(headers: object, name: str) -> list[str]:
    wanted = name.lower()
    return [value for hname, value in _header_pairs(headers) if hname.lower() == wanted]


def _cookies_array(raw: object) -> list[tuple[str, str]]:
    cookies: list[tuple[str, str]] = []
    if not isinstance(raw, list):
        return cookies
    for item in raw:
        if not isinstance(item, dict):
            continue
        lowered = {str(k).lower(): v for k, v in item.items()}
        name = lowered.get("name")
        value = _scalar_text(lowered.get("value"))
        if isinstance(name, str) and name and value is not None:
            cookies.append((name, value))
    return cookies


def _truthy_flag(value: object) -> bool:
    if value is True:
        return True
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in {"true", "1", "yes"}
    return False


def _array_cookie_attrs(item: dict) -> dict[str, str]:
    lowered = {str(k).lower(): v for k, v in item.items()}
    attrs: dict[str, str] = {}
    if _truthy_flag(lowered.get("httponly")):
        attrs["httponly"] = ""
    if _truthy_flag(lowered.get("secure")):
        attrs["secure"] = ""
    expires = lowered.get("expires")
    if isinstance(expires, (int, float)) and not isinstance(expires, bool):
        try:
            attrs["expires"] = datetime.fromtimestamp(expires, tz=UTC).isoformat()
        except (OverflowError, OSError, ValueError):
            pass
    elif isinstance(expires, str) and expires.strip():
        attrs["expires"] = expires.strip()
    for source, canonical in (
        ("maxage", "max-age"),
        ("max-age", "max-age"),
        ("max_age", "max-age"),
        ("path", "path"),
        ("domain", "domain"),
        ("samesite", "samesite"),
    ):
        raw = lowered.get(source)
        if raw is None or (canonical == "max-age" and canonical in attrs):
            continue
        text = _scalar_text(raw)
        if text is not None:
            attrs[canonical] = text
    return attrs


def _set_cookies_from_array(raw: object) -> list[SetCookie]:
    cookies: list[SetCookie] = []
    if not isinstance(raw, list):
        return cookies
    for item in raw:
        if not isinstance(item, dict):
            continue
        lowered = {str(k).lower(): v for k, v in item.items()}
        name = lowered.get("name")
        value = _scalar_text(lowered.get("value"))
        if not isinstance(name, str) or not name or value is None:
            continue
        cookies.append(SetCookie(name=name, value=value, attrs=_array_cookie_attrs(item)))
    return cookies


def _merge_presented(
    from_headers: list[tuple[str, str]], from_array: list[tuple[str, str]]
) -> list[tuple[str, str]]:
    """Union of Cookie-header pairs and the cookies array, header first."""
    seen: set[tuple[str, str]] = set()
    merged: list[tuple[str, str]] = []
    for name, value in from_headers + from_array:
        if (name, value) not in seen:
            seen.add((name, value))
            merged.append((name, value))
    return merged


def _merge_set_cookies(
    from_headers: list[SetCookie], from_array: list[SetCookie]
) -> list[SetCookie]:
    """Union of Set-Cookie headers and the cookies array.

    Chrome exports the same cookie in both places; keep one copy and let
    the array add attributes the header lacked (and vice versa).
    """
    merged: list[SetCookie] = []
    by_key: dict[tuple[str, str], SetCookie] = {}
    for cookie in from_headers:
        key = (cookie.name, cookie.value)
        if key not in by_key:
            by_key[key] = cookie
            merged.append(cookie)
    for cookie in from_array:
        key = (cookie.name, cookie.value)
        existing = by_key.get(key)
        if existing is None:
            by_key[key] = cookie
            merged.append(cookie)
        else:
            for attr_name, attr_value in cookie.attrs.items():
                existing.attrs.setdefault(attr_name, attr_value)
    return merged


@dataclass
class Entry:
    har_index: int
    timestamp: datetime | None
    method: str
    url: str
    scheme: str
    host: str
    path: str
    query_params: list[tuple[str, str]]
    post_params: list[tuple[str, str]]
    presented_cookies: list[tuple[str, str]]
    authorization: str | None
    status: int | None
    response_headers: list[tuple[str, str]]
    set_cookies: list[SetCookie]
    location: str | None
    response_text: str | None

    @property
    def body_fp(self) -> str | None:
        if self.response_text is None:
            return None
        return body_fingerprint(self.response_text)

    def response_json(self) -> object:
        if not self.response_text:
            return None
        try:
            return safe_json.loads(self.response_text)
        except (ValueError, TypeError, RecursionError):
            return None

    def response_json_keys(self) -> set[str]:
        parsed = self.response_json()
        if isinstance(parsed, dict):
            return {str(key) for key in parsed}
        return set()


@dataclass
class MalformedEntry:
    har_index: int
    reason: str


def parse_entry(raw: object, har_index: int) -> Entry | MalformedEntry:
    if not isinstance(raw, dict):
        return MalformedEntry(har_index, "entry is not an object")
    request = raw.get("request")
    response = raw.get("response")
    if not isinstance(request, dict):
        return MalformedEntry(har_index, "missing request object")
    if not isinstance(response, dict):
        return MalformedEntry(har_index, "missing response object")
    url = request.get("url")
    if not isinstance(url, str) or not url.strip():
        return MalformedEntry(har_index, "missing request url")
    if _has_unpaired_surrogate(url):
        return MalformedEntry(har_index, "request url has unpaired surrogates")
    try:
        split = urlsplit(url)
        host = (split.hostname or "").lower()
    except ValueError:
        return MalformedEntry(har_index, "unparseable request url")
    if not host:
        return MalformedEntry(har_index, "request url has no host")

    method_raw = request.get("method")
    if isinstance(method_raw, str) and (
        _has_unpaired_surrogate(method_raw)
        or any(ord(char) < 32 or ord(char) == 127 for char in method_raw)
    ):
        return MalformedEntry(har_index, "request method has control characters")
    method_text = method_raw.strip() if isinstance(method_raw, str) else ""
    method = (
        method_text.upper()
        if re.fullmatch(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+", method_text)
        else "GET"
    )

    query_params: list[tuple[str, str]] = []
    for name, value in parse_qsl(split.query, keep_blank_values=True):
        query_params.append((name, value))
    # HAR also carries a queryString array; merge any names not in the URL.
    # A name present in the URL with only blank values still counts as
    # carrying a value when the array supplies one (truncated URLs do this).
    seen_q: dict[str, bool] = {}
    for name, value in query_params:
        seen_q[name] = seen_q.get(name, False) or bool(value.strip())
    raw_qs = request.get("queryString")
    if isinstance(raw_qs, list):
        for item in raw_qs:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                value = item.get("value") if isinstance(item.get("value"), str) else ""
                if item["name"] not in seen_q or (not seen_q[item["name"]] and value.strip()):
                    query_params.append((item["name"], value))
                    seen_q[item["name"]] = seen_q.get(item["name"], False) or bool(
                        value.strip()
                    )

    post_params: list[tuple[str, str]] = []
    post_data = request.get("postData")
    if isinstance(post_data, dict):
        raw_params = post_data.get("params")
        if isinstance(raw_params, list):
            for item in raw_params:
                if isinstance(item, dict) and isinstance(item.get("name"), str):
                    value = item.get("value") if isinstance(item.get("value"), str) else ""
                    post_params.append((item["name"], value))
        text = post_data.get("text")
        if not post_params and isinstance(text, str) and text:
            mime = post_data.get("mimeType")
            if isinstance(mime, str) and "application/x-www-form-urlencoded" in mime:
                post_params.extend(parse_qsl(text, keep_blank_values=True))
            else:
                # JSON body: record field names only, never values.
                try:
                    parsed_body = safe_json.loads(text)
                except (ValueError, RecursionError):
                    parsed_body = None
                if isinstance(parsed_body, dict):
                    post_params.extend((str(key), "") for key in parsed_body)
                elif parsed_body is None and "=" in text:
                    # A urlencoded body whose mimeType is missing or wrong
                    # is not JSON; use its pairs so a refresh grant there
                    # is still recognised as one.
                    pairs = parse_qsl(text, keep_blank_values=True)
                    if pairs:
                        post_params.extend(pairs)

    from_headers: list[tuple[str, str]] = []
    for header_value in header_values(request.get("headers"), "cookie"):
        from_headers.extend(parse_cookie_header(header_value))
    # Headers and the cookies array mirror each other in most exports, but
    # either one can carry cookies the other lacks. Take the union.
    presented = _merge_presented(from_headers, _cookies_array(request.get("cookies")))

    auth_values = header_values(request.get("headers"), "authorization")
    authorization = auth_values[0] if auth_values else None

    status_raw = response.get("status")
    status: int | None = None
    if isinstance(status_raw, bool):
        status = None
    elif isinstance(status_raw, int):
        status = status_raw if 100 <= status_raw <= 599 else None
    elif isinstance(status_raw, float) and status_raw.is_integer():
        status = int(status_raw) if 100 <= status_raw <= 599 else None
    elif isinstance(status_raw, str) and re.fullmatch(r"\d{1,3}", status_raw.strip()):
        parsed_status = int(status_raw.strip())
        status = parsed_status if 100 <= parsed_status <= 599 else None

    header_cookies: list[SetCookie] = []
    for header_value in header_values(response.get("headers"), "set-cookie"):
        for piece in split_set_cookie_header(header_value):
            parsed_cookie = parse_set_cookie(piece)
            if parsed_cookie is not None:
                header_cookies.append(parsed_cookie)
    set_cookies = _merge_set_cookies(
        header_cookies, _set_cookies_from_array(response.get("cookies"))
    )
    cookie_names = [name for name, _ in presented] + [cookie.name for cookie in set_cookies]
    if any(
        _has_unpaired_surrogate(name) or _has_control_characters(name) for name in cookie_names
    ):
        return MalformedEntry(
            har_index, "cookie name has unpaired surrogates or control characters"
        )

    location_values = header_values(response.get("headers"), "location")
    location = location_values[0] if location_values else None
    if location is None or not location.strip():
        location = None
        redirect_url = response.get("redirectURL")
        if isinstance(redirect_url, str) and redirect_url.strip():
            location = redirect_url

    response_headers = _header_pairs(response.get("headers"))

    response_text: str | None = None
    content = response.get("content")
    if isinstance(content, dict) and isinstance(content.get("text"), str):
        response_text = content["text"]
        encoding = content.get("encoding")
        if isinstance(encoding, str) and encoding.strip().lower() == "base64":
            try:
                decoded = base64.b64decode(response_text, validate=False)
                response_text = decoded.decode("utf-8", errors="replace")
            except (binascii.Error, ValueError):
                pass

    return Entry(
        har_index=har_index,
        timestamp=parse_timestamp(raw.get("startedDateTime")),
        method=method,
        url=url,
        scheme=split.scheme.lower(),
        host=host,
        path=split.path or "/",
        query_params=query_params,
        post_params=post_params,
        presented_cookies=presented,
        authorization=authorization,
        status=status,
        response_headers=response_headers,
        set_cookies=set_cookies,
        location=location,
        response_text=response_text,
    )


def load_har(path: Path) -> tuple[list[Entry], list[MalformedEntry]]:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise HarFormatError(f"cannot read {path}: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise HarFormatError(f"{path} is not valid UTF-8 text: {exc}") from exc
    try:
        document = safe_json.loads(text)
    except RecursionError as exc:
        raise HarFormatError(f"{path} is not valid JSON: nested too deeply") from exc
    except ValueError as exc:
        raise HarFormatError(f"{path} is not valid JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise HarFormatError(f"{path}: top-level JSON value is not an object")
    log = document.get("log")
    if not isinstance(log, dict):
        raise HarFormatError(f"{path}: missing 'log' object (not a HAR file?)")
    entries_raw = log.get("entries")
    if not isinstance(entries_raw, list):
        raise HarFormatError(f"{path}: missing 'log.entries' list (not a HAR file?)")

    entries: list[Entry] = []
    malformed: list[MalformedEntry] = []
    for index, raw in enumerate(entries_raw):
        try:
            parsed = parse_entry(raw, index)
        except Exception:
            parsed = MalformedEntry(index, "entry could not be parsed")
        if isinstance(parsed, MalformedEntry):
            malformed.append(parsed)
        else:
            entries.append(parsed)
    # Stable sort by timestamp. An entry without one inherits the previous
    # entry's time for ordering purposes only, so interleaved timestamp-less
    # entries stay in file order instead of sinking to the end.
    epoch = datetime.min.replace(tzinfo=UTC)
    effective: list[datetime] = []
    last = epoch
    for entry in entries:
        if entry.timestamp is not None:
            last = entry.timestamp
        effective.append(last)
    order = sorted(range(len(entries)), key=lambda i: effective[i])
    entries = [entries[i] for i in order]
    return entries, malformed
