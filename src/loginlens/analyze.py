"""Timeline reconstruction and auth-flow findings from parsed HAR entries."""

from __future__ import annotations

import base64
import binascii
import bisect
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from loginlens import _safe_json as safe_json
from loginlens.classify import (
    TOKEN_IN_QUERY_NAMES,
    ClassifierConfig,
    EventFacts,
    classify_event,
    finding_event_label,
    is_non_session_cookie_name,
    is_tracked_cookie_name,
    keyword_category,
)
from loginlens.har import (
    Entry,
    MalformedEntry,
    authorization_fingerprint,
    body_fingerprint,
    fingerprint,
    load_har,
)

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
TOKEN_JSON_KEYS = {
    "token",
    "access_token",
    "access-token",
    "accesstoken",
    "id_token",
    "id-token",
    "refresh_token",
    "refresh-token",
    "refreshtoken",
    "session",
    "session_token",
    "session-token",
    "sessiontoken",
    "session_id",
    "session-id",
    "auth_token",
    "auth-token",
    "authtoken",
    "bearer",
    "jwt",
}
# Boolean-ish keys that, when actually true on an auth response, are
# success evidence for SPA endpoints that return 200 either way.
DEFAULT_TRUE_JSON_KEYS = {
    "ok",
    "success",
    "authenticated",
    "is_authenticated",
    "isauthenticated",
    "logged_in",
    "loggedin",
    "logged-in",
    "is_logged_in",
    "isloggedin",
    "is-authenticated",
    "is-logged-in",
}
_AUTH_FLOW_EVENTS = {
    "login_page",
    "login_attempt",
    "mfa_page",
    "mfa_step",
    "password_reset_page",
    "password_reset_request",
    "logout",
    "sso_callback",
    "token_endpoint",
    "token_refresh",
    "authorize_request",
}
def _is_auth_success(item: dict) -> bool:
    """True only for an auth event whose outcome is actually success.

    ``sso_callback`` is also the label for a failed callback, so the
    display label alone must never be treated as success.
    """
    if item["outcome"] != "success":
        return False
    return item["event"] in {"login_attempt", "mfa_step", "sso_callback", "token_endpoint"}


def _is_login_redirect_path(path: str, config: ClassifierConfig) -> bool:
    return config.exact_category(path) == "login" or keyword_category(path) == "login"


_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)


def _is_token_like_segment(segment: str) -> bool:
    """Path/name segments that carry a credential rather than a resource name.

    Deliberately narrow (UUID, long hex, JWT shape, long mixed-case random
    strings) so ordinary slugs and page names stay readable in timelines.
    """
    if _UUID_RE.fullmatch(segment):
        return True
    if len(segment) >= 32 and re.fullmatch(r"[0-9a-fA-F]+", segment):
        return True
    parts = segment.split(".")
    if (
        len(parts) == 3
        and sum(len(part) for part in parts) >= 30
        and all(re.fullmatch(r"[A-Za-z0-9_\-]+", part) for part in parts)
    ):
        return True
    return bool(
        len(segment) >= 40
        and re.fullmatch(r"[A-Za-z0-9_\-]+", segment)
        and any(char.isdigit() for char in segment)
        and any(char.islower() for char in segment)
        and any(char.isupper() for char in segment)
    )


def _safe_display(text: str) -> str:
    """Make an untrusted capture string safe to print in a report.

    Paths, parameter names, and hosts come from the capture. A raw ESC or
    newline in one would otherwise land in human/Markdown output as a
    terminal escape or a forged extra report line.
    """
    return "".join(
        "?"
        if ord(char) < 32 or ord(char) == 127 or 0xD800 <= ord(char) <= 0xDFFF
        else char
        for char in text
    )


def _display_segment(segment: str) -> str:
    if _is_token_like_segment(segment):
        return f"<{fingerprint(segment)[:8]}>"
    return _safe_display(segment)


def _display_path(path: str) -> str:
    return "/".join(_display_segment(part) for part in path.split("/"))


def _display_param_name(name: str) -> str:
    return _display_segment(name)


def _is_loopback_host(host: str) -> bool:
    lowered = host.lower()
    return (
        lowered in {"localhost", "::1"}
        or lowered.endswith(".localhost")
        or bool(re.fullmatch(r"127\.\d{1,3}\.\d{1,3}\.\d{1,3}", lowered))
    )


_STATIC_SUFFIXES = (
    ".css",
    ".js",
    ".mjs",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".map",
    ".webp",
    ".avif",
    ".mp4",
    ".mp3",
    ".wav",
)


def _walk_dicts(node: object):
    stack = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, dict):
            yield current
            stack.extend(current.values())
        elif isinstance(current, (list, tuple)):
            stack.extend(current)


def _dict_get_ci(mapping: dict, key_lower: str) -> tuple[bool, object]:
    for key, value in mapping.items():
        if str(key).lower() == key_lower:
            return True, value
    return False, None


def _truthy_success_value(value: object) -> bool:
    if value is True:
        return True
    if isinstance(value, bool):
        return False
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() not in {
            "",
            "false",
            "0",
            "no",
            "error",
            "failure",
            "failed",
            "null",
            "none",
        }
    if isinstance(value, (dict, list, tuple)):
        return len(value) > 0
    return False


def _strict_true(value: object) -> bool:
    if value is True:
        return True
    if isinstance(value, bool):
        return False
    if isinstance(value, (int, float)):
        return value == 1
    if isinstance(value, str):
        return value.strip().lower() in {"true", "1", "yes"}
    return False


def _strict_false(value: object) -> bool:
    if value is False:
        return True
    if isinstance(value, bool):
        return False
    if isinstance(value, (int, float)):
        return value == 0
    if isinstance(value, str):
        return value.strip().lower() in {"false", "0", "no"}
    return False


def _tokens_issued(parsed: object) -> bool:
    for mapping in _walk_dicts(parsed):
        for key, value in mapping.items():
            if str(key).lower() not in TOKEN_JSON_KEYS:
                continue
            if isinstance(value, str) and value.strip():
                return True
            if isinstance(value, (dict, list)) and value:
                return True
    return False


def _token_values(parsed: object) -> list[str]:
    """Token-shaped string values in a response body (internal use only).

    Compared against the credential presented before authentication so a
    capture that ends at the login response still proves rotation (or the
    lack of it). These values are never written to a report.
    """
    values: list[str] = []
    for mapping in _walk_dicts(parsed):
        for key, value in mapping.items():
            if str(key).lower() in TOKEN_JSON_KEYS and isinstance(value, str) and value.strip():
                values.append(value.strip())
    return values


def _authorization_credential(value: str) -> str:
    normalized = re.sub(r"\s+", " ", value.strip())
    scheme, separator, rest = normalized.partition(" ")
    if separator and re.fullmatch(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+", scheme):
        return rest.strip()
    return normalized


def _decode_jwt(value: str) -> tuple[dict, dict] | None:
    """Decode a JWT header and payload. No signature check is made.

    Only values that parse as three base64url segments whose first two
    decode to JSON objects, with a non-empty string ``alg`` header, count
    as JWTs here. Opaque tokens with dots in them stay opaque. The third
    segment may be empty only for an ``alg=none`` header, which is how an
    unsigned token is serialised.
    """
    parts = value.strip().split(".")
    if len(parts) != 3 or not parts[0] or not parts[1]:
        return None
    if not all(re.fullmatch(r"[A-Za-z0-9_\-]+", part) for part in parts[:2]):
        return None
    if parts[2] and not re.fullmatch(r"[A-Za-z0-9_\-]+", parts[2]):
        return None
    decoded: list[dict] = []
    for part in parts[:2]:
        padded = part + "=" * (-len(part) % 4)
        try:
            raw_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
            parsed = safe_json.loads(raw_bytes.decode("utf-8"))
        except (ValueError, TypeError, binascii.Error, UnicodeDecodeError, RecursionError):
            return None
        if not isinstance(parsed, dict):
            return None
        decoded.append(parsed)
    alg = decoded[0].get("alg")
    if not isinstance(alg, str) or not alg.strip():
        return None
    if not parts[2] and alg.strip().lower() != "none":
        return None
    return decoded[0], decoded[1]


def _jwt_alg_display(alg: str) -> str:
    if re.fullmatch(r"[A-Za-z0-9_+\-]{1,32}", alg):
        return alg
    return f"<fingerprint {fingerprint(alg)}>"


def _jwt_claim_name_display(name: str) -> str:
    if re.fullmatch(r"[A-Za-z0-9_.\-]{1,64}", name):
        return name
    return f"<claim-name {fingerprint(name)}>"


def _is_refresh_grant(entry: Entry) -> bool:
    for name, value in entry.query_params + entry.post_params:
        lowered = name.lower()
        if lowered == "refresh_token":
            return True
        if lowered == "grant_type" and value.strip().lower() == "refresh_token":
            return True
    return False


def _default_json_success(parsed: object) -> bool:
    for mapping in _walk_dicts(parsed):
        for key, value in mapping.items():
            if str(key).lower() in DEFAULT_TRUE_JSON_KEYS and _strict_true(value):
                return True
    return False


def _explicit_json_failure(parsed: object) -> bool:
    for mapping in _walk_dicts(parsed):
        for key, value in mapping.items():
            if str(key).lower() in DEFAULT_TRUE_JSON_KEYS and _strict_false(value):
                return True
    return False


def _configured_json_success(parsed: object, config: ClassifierConfig) -> bool:
    if parsed is None:
        return False
    for dotted in config.success_json_keys:
        parts = dotted.lower().split(".")
        if len(parts) > 1:
            node: object = parsed
            found = True
            for part in parts:
                if not isinstance(node, dict):
                    found = False
                    break
                hit, node = _dict_get_ci(node, part)
                if not hit:
                    found = False
                    break
            if found and _truthy_success_value(node):
                return True
        else:
            for mapping in _walk_dicts(parsed):
                hit, value = _dict_get_ci(mapping, parts[0])
                if hit and _truthy_success_value(value):
                    return True
    return False


def _content_type(entry: Entry) -> str | None:
    for header_name, header_value in entry.response_headers:
        if header_name.lower() == "content-type":
            return header_value.lower()
    return None


def _is_static_asset(entry: Entry) -> bool:
    if entry.path.lower().endswith(_STATIC_SUFFIXES):
        return True
    content_type = _content_type(entry)
    if content_type is None:
        return False
    media = content_type.split(";", 1)[0].strip()
    static_media = (
        "text/css",
        "application/javascript",
        "text/javascript",
        "image/",
        "font/",
        "video/",
        "audio/",
    )
    return media.startswith(static_media) or media in {
        "application/font-woff",
        "application/font-woff2",
        "application/x-font-ttf",
    }


def _looks_like_login_content(entry: Entry) -> bool:
    content_type = _content_type(entry)
    if content_type is not None and "json" in content_type:
        return False
    text = entry.response_text
    if not text:
        return False
    lowered = text.lower()
    type_attr = re.compile(r"""\btype\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""")
    for tag in re.findall(r"<input\b[^>]*>", lowered):
        match = type_attr.search(tag)
        if match and next(group for group in match.groups() if group is not None) == "password":
            return True
    return False


_VOLATILE_KEY_PARTS = (
    "csrf",
    "xsrf",
    "nonce",
    "request_id",
    "requestid",
    "trace_id",
    "traceid",
    "correlation",
    "timestamp",
)


def _volatile_runs(text: str) -> str:
    text = _UUID_RE.sub("<volatile>", text)
    text = re.sub(
        r"\d{4}-\d{2}-\d{2}[T ]\d{1,2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?",
        "<volatile>",
        text,
    )
    text = re.sub(r"\b\d{1,2}:\d{2}:\d{2}\b", "<volatile>", text)

    def replace(match: re.Match[str]) -> str:
        run = match.group(0)
        if any(char.isdigit() for char in run) and any(char.isalpha() for char in run):
            return "<volatile>"
        return run

    return re.sub(r"[A-Za-z0-9_\-]{20,}", replace, text)


def _strip_volatile(node: object) -> object:
    if isinstance(node, dict):
        cleaned: dict[object, object] = {}
        for key, value in node.items():
            lowered = str(key).lower()
            if any(part in lowered for part in _VOLATILE_KEY_PARTS):
                continue
            cleaned[key] = _strip_volatile(value)
        return cleaned
    if isinstance(node, list):
        return [_strip_volatile(item) for item in node]
    if isinstance(node, str):
        return _volatile_runs(node)
    return node


def _failure_body_fingerprint(entry: Entry) -> str | None:
    """Fingerprint a failed-login body with per-request values normalized out.

    Re-rendered login forms carry a fresh CSRF hidden field (and reflected
    username) on every failure, and JSON errors carry request ids and
    timestamps. Fingerprinting those verbatim flags every app. Normalize
    volatile values first; genuinely different failure messages still differ.
    """
    text = entry.response_text
    if text is None:
        return None
    parsed = entry.response_json()
    if isinstance(parsed, (dict, list)):
        try:
            normalized = json.dumps(
                _strip_volatile(parsed), sort_keys=True, separators=(",", ":"), default=str
            )
            return body_fingerprint(normalized)
        except (RecursionError, ValueError):
            pass
    normalized_text = re.sub(
        r"\bvalue(\s*=\s*)(\"[^\"]*\"|'[^']*'|[^\s>]+)", r"value\1\"\"", text, flags=re.IGNORECASE
    )
    return body_fingerprint(_volatile_runs(normalized_text))


def _finding(
    code: str,
    severity: str,
    title: str,
    what: str,
    why: str,
    remediation: str,
    evidence: list[str],
    entry_index: int | None,
    har_index: int | None,
    file_label: str,
) -> dict:
    return {
        "code": code,
        "severity": severity,
        "title": title,
        "what": what,
        "why": why,
        "evidence": evidence,
        "remediation": remediation,
        "entry_index": entry_index,
        "har_index": har_index,
        "file": file_label,
    }


def classify_redirect(request_url: str, location: str | None) -> dict | None:
    if location is None or not location.strip():
        return None
    # Browsers remove ASCII tab/newline anywhere in a URL and treat
    # backslashes like slashes in redirect targets, so "/\evil.example.test"
    # is protocol-relative to them. Classify that normalized form or the
    # open redirect is missed.
    location = re.sub(r"[\t\r\n]+", "", location.strip()).replace("\\", "/")
    try:
        req = urlsplit(request_url)
        req_host = (req.hostname or "").lower()
        scheme_match = re.match(r"^([A-Za-z][A-Za-z0-9+.\-]*):", location)
        if scheme_match and scheme_match.group(1).lower() not in {"http", "https"}:
            return {"kind": "malformed", "host": "", "path": "/", "resolved": location}
        if location.startswith("//"):
            # Browsers skip any number of leading slashes for special
            # schemes, so "///evil.example.test/x" still lands on that host.
            parsed = urlsplit("//" + location.lstrip("/"))
            kind = "protocol-relative"
            host = (parsed.hostname or "").lower()
            path = parsed.path or "/"
            if not host:
                return {"kind": "malformed", "host": "", "path": path, "resolved": location}
            location = "//" + location.lstrip("/")
        elif scheme_match:
            # http/https with any slash count (including none):
            # "https:evil.example.test/x" lands on that host in a browser.
            scheme = scheme_match.group(1).lower()
            rest = location[scheme_match.end() :].lstrip(" /")
            if not rest:
                return {"kind": "malformed", "host": "", "path": "/", "resolved": location}
            normalized = f"{scheme}://{rest}"
            parsed = urlsplit(normalized)
            host = (parsed.hostname or "").lower()
            path = parsed.path or "/"
            if not host:
                return {"kind": "malformed", "host": "", "path": path, "resolved": location}
            kind = "same-host" if host == req_host else "external"
            location = normalized
        elif location.startswith("/"):
            kind = "relative"
            parsed = urlsplit(location)
            host = req_host
            path = parsed.path or "/"
        else:
            resolved = urljoin(request_url, location)
            parsed = urlsplit(resolved)
            host = (parsed.hostname or "").lower()
            path = parsed.path or "/"
            kind = "same-host" if host == req_host else "external"
            return {"kind": kind, "host": host, "path": path, "resolved": resolved}
        resolved = urljoin(request_url, location)
        return {"kind": kind, "host": host, "path": path, "resolved": resolved}
    except ValueError:
        return {"kind": "malformed", "host": "", "path": "/", "resolved": location}


def _has_password_field(entry: Entry, config: ClassifierConfig) -> bool:
    names = {n for n, _ in entry.query_params} | {n for n, _ in entry.post_params}
    return any(name.lower() in config.password_param_names for name in names)


def analyze_entries(
    entries: list[Entry],
    malformed: list[MalformedEntry],
    config: ClassifierConfig,
    file_label: str,
) -> dict:
    file_label = _safe_display(file_label)
    findings: list[dict] = []

    # --- first pass: per-entry raw facts ---------------------------------
    raw: list[dict] = []
    for entry in entries:
        session_like_names = {
            cookie.name
            for cookie in entry.set_cookies
            if is_tracked_cookie_name(cookie.name, config)
        }
        redirect = classify_redirect(entry.url, entry.location)
        parsed_json = entry.response_json()
        tokens_issued = _tokens_issued(parsed_json)
        success_evidence = (
            _configured_json_success(parsed_json, config)
            or _default_json_success(parsed_json)
            or (entry.status is not None and entry.status in config.success_statuses)
        )
        redirect_path = redirect["path"] if redirect else None
        redirect_to_login = bool(
            redirect
            and redirect_path is not None
            and (
                redirect["kind"] in {"relative", "same-host"}
                or (redirect["kind"] == "protocol-relative" and redirect["host"] == entry.host)
            )
            and _is_login_redirect_path(redirect_path, config)
        )
        facts = EventFacts(
            method=entry.method,
            path=entry.path,
            status=entry.status,
            sets_session_cookie=any(
                c.value != "" for c in entry.set_cookies if c.name in session_like_names
            ),
            has_password_field=_has_password_field(entry, config),
            redirect_path=redirect_path,
            tokens_issued=tokens_issued,
            success_evidence=success_evidence,
            explicit_failure=_explicit_json_failure(parsed_json),
            redirect_to_login=redirect_to_login,
            is_refresh_grant=_is_refresh_grant(entry),
        )
        event, outcome = classify_event(facts, config)
        presented = [
            (name, value)
            for name, value in entry.presented_cookies
            if is_tracked_cookie_name(name, config)
        ]
        raw.append(
            {
                "entry": entry,
                "event": event,
                "outcome": outcome,
                "display_event": finding_event_label(event, outcome),
                "redirect": redirect,
                "session_presented_raw": presented,
                "body_tokens": _token_values(parsed_json),
            }
        )

    # Session material is identified two ways:
    #  1. by name (well-known names, session-token names, --session-cookie),
    #     except known non-session names (analytics, CSRF, preferences,
    #     load-balancer stickiness, bot-management cookies);
    #  2. by behaviour: an unknown-name cookie that the auth response sets,
    #     or that was already presented before authentication, and that is
    #     then sent on a post-auth request to a non-login page, with a
    #     session-length value. A cookie merely set by the auth response
    #     (a re-issued CSRF cookie, say) proves nothing on its own.
    tracked_names: set[str] = set()
    for item in raw:
        for name, _ in item["session_presented_raw"]:
            tracked_names.add(name)
        for cookie in item["entry"].set_cookies:
            if is_tracked_cookie_name(cookie.name, config):
                tracked_names.add(cookie.name)

    def _host_related(first: str, second: str) -> bool:
        return (
            first == second
            or first.endswith("." + second)
            or second.endswith("." + first)
        )

    def _is_post_auth_use(idx: int) -> bool:
        entry = entries[idx]
        item = raw[idx]
        if entry.status is not None and entry.status >= 400:
            return False
        if item["event"] in _AUTH_FLOW_EVENTS or item["display_event"] in _AUTH_FLOW_EVENTS:
            return False
        if keyword_category(entry.path) in {"login", "mfa", "logout", "password_reset"}:
            return False
        if _is_static_asset(entry):
            return False
        return True

    for idx, item in enumerate(raw):
        if not _is_auth_success(item):
            continue
        auth_entry = entries[idx]
        before_values: dict[str, list[str]] = {}
        for prev in range(idx + 1):
            for name, value in entries[prev].presented_cookies:
                if value != "":
                    before_values.setdefault(name, []).append(value)
        set_values: dict[str, list[str]] = {}
        for cookie in auth_entry.set_cookies:
            if cookie.value != "":
                set_values.setdefault(cookie.name, []).append(cookie.value)
        after_values: dict[str, list[str]] = {}
        for nxt in range(idx + 1, len(entries)):
            if _is_post_auth_use(nxt) and _host_related(entries[nxt].host, auth_entry.host):
                for name, value in entries[nxt].presented_cookies:
                    if value != "":
                        after_values.setdefault(name, []).append(value)
        candidate_names = (set(before_values) | set(set_values)) & set(after_values)
        for name in candidate_names:
            if name in tracked_names:
                continue
            if name.strip().lower() in config.session_cookie_names:
                tracked_names.add(name)
                continue
            if is_non_session_cookie_name(name):
                continue
            # Behaviour alone is weak evidence: a preference cookie rides
            # across login exactly like a session cookie does. Require a
            # candidate value with session-like length before promoting an
            # unknown name; short values ("en", "dark", "1") stay untracked.
            values = before_values.get(name, []) + set_values.get(name, []) + after_values[name]
            if values and max(len(value) for value in values) >= 8:
                tracked_names.add(name)

    def presented_tracked(idx: int) -> list[tuple[str, str, str, str]]:
        """(kind, name, fingerprint, value) for tracked material presented."""
        entry = entries[idx]
        out: list[tuple[str, str, str, str]] = []
        for name, value in entry.presented_cookies:
            if name in tracked_names and value != "":
                out.append(("cookie", name, fingerprint(value), value))
        if entry.authorization:
            out.append(
                (
                    "authorization",
                    "Authorization",
                    authorization_fingerprint(entry.authorization),
                    entry.authorization,
                )
            )
        return out

    def set_tracked(idx: int) -> dict[tuple[str, str], str]:
        """Material -> fingerprint newly set by this entry's response."""
        entry = entries[idx]
        out: dict[tuple[str, str], str] = {}
        for cookie in entry.set_cookies:
            if cookie.name in tracked_names and cookie.value != "":
                out[("cookie", cookie.name)] = cookie.fingerprint
        for header_name, header_value in entry.response_headers:
            if header_name.lower() == "authorization" and header_value:
                out[("authorization", "Authorization")] = authorization_fingerprint(header_value)
        return out

    # --- rotation around successful auth events --------------------------
    rotation_detail: dict[int, list[dict]] = {}
    rotations = {"observed": 0, "not_rotated": 0, "unverifiable": 0}
    for idx, item in enumerate(raw):
        if not _is_auth_success(item):
            continue
        entry = entries[idx]
        # The authentication request itself usually presents the pre-auth
        # session, so the search for the "before" value includes entry idx.
        # Searches stay on hosts related to the auth host (a same-named
        # cookie on an unrelated host is a different credential) and stop
        # at session boundaries: a logout before this login ends the old
        # session, and a later auth success must not supply the "after"
        # value for this one.
        before: dict[tuple[str, str], str] = {}
        before_raw: dict[tuple[str, str], str] = {}
        for prev in range(idx, -1, -1):
            if prev < idx and not _host_related(entries[prev].host, entry.host):
                continue
            if (
                prev < idx
                and raw[prev]["event"] == "logout"
                and raw[prev]["outcome"] == "success"
            ):
                break
            for kind, name, fp, value in presented_tracked(prev):
                before.setdefault((kind, name), fp)
                before_raw.setdefault((kind, name), value)
        set_now = set_tracked(idx)
        after: dict[tuple[str, str], str] = {}
        for key, fp in set_now.items():
            after[key] = fp
        body_tokens = item.get("body_tokens") or []
        for key in list(before):
            if key in after:
                continue
            # A token issued in the JSON body is the Authorization material
            # for stateless logins. If it is the same credential the client
            # presented before, the capture need not continue past the
            # login response for the comparison to be made.
            if key == ("authorization", "Authorization") and body_tokens:
                credential = _authorization_credential(before_raw.get(key, ""))
                if credential and credential in body_tokens:
                    after[key] = before[key]
                else:
                    after[key] = fingerprint(sorted(body_tokens)[0])
                continue
            for nxt in range(idx + 1, len(entries)):
                if not _host_related(entries[nxt].host, entry.host):
                    continue
                # The next authentication boundary (an MFA step completing
                # the same login, a re-login) owns its own rotation check.
                # Its request presents the pre-auth value for that boundary;
                # consuming it here would blame this login for a rotation
                # the next step performs. Stop before reading it, so the
                # result is unverifiable rather than a fixation finding.
                if _is_auth_success(raw[nxt]):
                    break
                for kind, name, fp, _value in presented_tracked(nxt):
                    if (kind, name) == key:
                        after[key] = fp
                        break
                if key in after:
                    break
                if raw[nxt]["event"] == "logout" and raw[nxt]["outcome"] == "success":
                    break
        details: list[dict] = []
        unrotated_evidence: list[str] = []
        label = {
            "login_attempt": "login",
            "mfa_step": "MFA step",
            "sso_callback": "SSO callback",
            "token_endpoint": "token endpoint",
        }[item["event"]]
        for (kind, name), before_fp in sorted(before.items()):
            after_fp = after.get((kind, name))
            if after_fp is None:
                rotations["unverifiable"] += 1
                details.append(
                    {
                        "material": name,
                        "kind": kind,
                        "before": before_fp,
                        "after": None,
                        "result": "unverifiable",
                    }
                )
            elif after_fp == before_fp:
                rotations["not_rotated"] += 1
                details.append(
                    {
                        "material": name,
                        "kind": kind,
                        "before": before_fp,
                        "after": after_fp,
                        "result": "not_rotated",
                    }
                )
                unrotated_evidence.append(
                    f"{kind} '{name}' fingerprint {before_fp} presented before the {label} "
                    f"and again after it with the same fingerprint"
                )
            else:
                rotations["observed"] += 1
                details.append(
                    {
                        "material": name,
                        "kind": kind,
                        "before": before_fp,
                        "after": after_fp,
                        "result": "rotated",
                    }
                )
        rotation_detail[idx] = details
        if unrotated_evidence:
            findings.append(
                _finding(
                    code="AUTH_SESSION_NOT_ROTATED",
                    severity="high",
                    title=f"Session material not rotated on {label}",
                    what=(
                        "The same session credential appeared before and after authentication, "
                        "with no new value issued by the authentication response."
                    ),
                    why=(
                        "A pre-auth session identifier that survives login can be fixed by an "
                        "attacker before the victim logs in (session fixation), and keeps any "
                        "privileges or data bound to the old session after the user authenticates."
                    ),
                    remediation=(
                        "Invalidate the pre-auth session on login (and on MFA completion / "
                        "privilege change) and issue a fresh session identifier in that response."
                    ),
                    evidence=unrotated_evidence,
                    entry_index=idx,
                    har_index=entry.har_index,
                    file_label=file_label,
                )
            )

    # --- logout: clearing and reuse --------------------------------------
    for idx, item in enumerate(raw):
        if item["event"] != "logout" or item["outcome"] != "success":
            continue
        entry = entries[idx]
        pre_logout = presented_tracked(idx)
        if not pre_logout:
            continue
        cleared_names = {
            cookie.name for cookie in entry.set_cookies if cookie.is_cleared(entry.timestamp)
        }
        def _is_successful_reuse(nxt: int) -> bool:
            # Presenting the old value is not reuse: after logout the
            # browser keeps sending it until the cookie is cleared, and
            # the server answers with a redirect to login (or the login
            # page itself). Reuse needs a 2xx response with non-login
            # content, which shows the value was accepted as a credential.
            reuse_entry = entries[nxt]
            status = reuse_entry.status
            if status is None or not 200 <= status <= 299:
                return False
            item = raw[nxt]
            if item["event"] in _AUTH_FLOW_EVENTS or item["display_event"] in _AUTH_FLOW_EVENTS:
                return False
            if keyword_category(reuse_entry.path) in {
                "login",
                "mfa",
                "logout",
                "password_reset",
            }:
                return False
            if _is_static_asset(reuse_entry):
                return False
            if _looks_like_login_content(reuse_entry):
                return False
            return True

        reused_evidence: list[str] = []
        not_cleared_cookies: list[str] = []
        for kind, name, fp, _value in pre_logout:
            reuse_idx: int | None = None
            for nxt in range(idx + 1, len(entries)):
                if not _host_related(entries[nxt].host, entry.host):
                    continue
                if raw[nxt]["event"] == "logout":
                    continue
                # A later successful login starts a new session; presenting
                # the old value after it is that login's rotation problem,
                # not reuse after this logout.
                if _is_auth_success(raw[nxt]):
                    break
                if not _is_successful_reuse(nxt):
                    continue
                for k2, n2, fp2, _v2 in presented_tracked(nxt):
                    if (k2, n2, fp2) == (kind, name, fp):
                        reuse_idx = nxt
                        break
                if reuse_idx is not None:
                    break
            if reuse_idx is not None:
                reuse_entry = entries[reuse_idx]
                reused_evidence.append(
                    f"{kind} '{name}' (fingerprint {fp}) was still presented in entry "
                    f"{reuse_idx} ({reuse_entry.method} {_display_path(reuse_entry.path)} "
                    f"{reuse_entry.status}) after logout"
                )
            elif kind == "cookie" and name not in cleared_names:
                not_cleared_cookies.append(name)
        if reused_evidence:
            findings.append(
                _finding(
                    code="SESSION_REUSED_AFTER_LOGOUT",
                    severity="high",
                    title="Session still presented after logout",
                    what=(
                        "A session credential used before logout was presented again "
                        "after the logout request and the response was a 2xx with "
                        "non-login content."
                    ),
                    why=(
                        "If the server still accepts it, the session was never invalidated: "
                        "a copied cookie keeps working after the user believes they logged out."
                    ),
                    remediation=(
                        "Invalidate it server-side on logout, expire the cookie in the logout "
                        "response (empty value, past Expires or Max-Age=0), and reject the old "
                        "identifier afterwards."
                    ),
                    evidence=reused_evidence,
                    entry_index=idx,
                    har_index=entry.har_index,
                    file_label=file_label,
                )
            )
        if not_cleared_cookies:
            findings.append(
                _finding(
                    code="LOGOUT_DOES_NOT_CLEAR_SESSION_COOKIE",
                    severity="low",
                    title="Logout response does not expire the session cookie",
                    what=(
                        "The logout response sets no expiring Set-Cookie for: "
                        + ", ".join(sorted(set(not_cleared_cookies)))
                        + "."
                    ),
                    why=(
                        "The browser keeps sending the old session cookie. That is only "
                        "hygiene if the server invalidated it too, which a HAR cannot prove."
                    ),
                    remediation=(
                        "Expire the session cookie in the logout response; invalidate the session "
                        "server-side; confirm the old value is rejected on a following request."
                    ),
                    evidence=[
                        f"logout entry {idx} ({entry.method} {_display_path(entry.path)}) "
                        "presented the session "
                        "cookie but its response contained no clearing Set-Cookie for it"
                    ],
                    entry_index=idx,
                    har_index=entry.har_index,
                    file_label=file_label,
                )
            )

    # --- protected content served before MFA completes ----------------------
    # The gap opens only once an MFA step is actually presented: the login
    # response redirects to an MFA path, or an MFA page/step request
    # follows the login. A protected request between the password login
    # and the first MFA presentation is not counted, because the capture
    # does not show the app had challenged for the second factor yet (the
    # healthy fixture redirects to /dashboard and only later posts an MFA
    # step-up). Once presented, any 2xx non-login, non-auth response that
    # presents session material before an MFA success is the finding.
    def _is_protected_use(check_idx: int) -> bool:
        check_entry = entries[check_idx]
        status = check_entry.status
        if status is None or not 200 <= status <= 299:
            return False
        check_item = raw[check_idx]
        if (
            check_item["event"] in _AUTH_FLOW_EVENTS
            or check_item["display_event"] in _AUTH_FLOW_EVENTS
        ):
            return False
        if keyword_category(check_entry.path) in {
            "login",
            "mfa",
            "logout",
            "password_reset",
        }:
            return False
        if _is_static_asset(check_entry):
            return False
        if _looks_like_login_content(check_entry):
            return False
        return bool(presented_tracked(check_idx))

    def _is_mfa_redirect_path(path: str) -> bool:
        return config.exact_category(path) == "mfa" or keyword_category(path) == "mfa"

    for login_idx, item in enumerate(raw):
        if item["event"] != "login_attempt" or item["outcome"] != "success":
            continue
        login_entry = entries[login_idx]
        redirect = item["redirect"]
        redirect_to_mfa = bool(
            redirect
            and redirect["path"] is not None
            and (
                redirect["kind"] in {"relative", "same-host"}
                or (
                    redirect["kind"] == "protocol-relative"
                    and redirect["host"] == login_entry.host
                )
            )
            and _is_mfa_redirect_path(redirect["path"])
        )
        mfa_presented = redirect_to_mfa
        if not mfa_presented:
            for nxt in range(login_idx + 1, len(entries)):
                nxt_item = raw[nxt]
                if nxt_item["event"] == "logout" and nxt_item["outcome"] == "success":
                    break
                if _is_auth_success(nxt_item) and nxt_item["event"] in {
                    "login_attempt",
                    "token_endpoint",
                    "sso_callback",
                }:
                    break
                if nxt_item["event"] in {"mfa_page", "mfa_step"}:
                    if _is_auth_success(nxt_item):
                        # MFA completed at its first presentation in the
                        # capture; there was no pending window to abuse.
                        break
                    mfa_presented = True
                    break
            if not mfa_presented:
                continue
        offending: list[int] = []
        for nxt in range(login_idx + 1, len(entries)):
            nxt_item = raw[nxt]
            if _is_auth_success(nxt_item) and nxt_item["event"] == "mfa_step":
                break
            if _is_auth_success(nxt_item) and nxt_item["event"] in {
                "login_attempt",
                "token_endpoint",
                "sso_callback",
            }:
                break
            if nxt_item["event"] == "logout" and nxt_item["outcome"] == "success":
                break
            if not _host_related(entries[nxt].host, login_entry.host):
                continue
            if _is_protected_use(nxt):
                offending.append(nxt)
        if not offending:
            continue
        gap_evidence: list[str] = []
        for nxt in offending:
            gap_entry = entries[nxt]
            materials = ", ".join(
                f"{kind} '{name}' fingerprint {fp}"
                for kind, name, fp, _value in presented_tracked(nxt)
            )
            gap_evidence.append(
                f"entry {nxt} ({gap_entry.method} {_display_path(gap_entry.path)} "
                f"{gap_entry.status}) presented {materials} before MFA completion"
            )
        findings.append(
            _finding(
                code="AUTH_BEFORE_MFA_COMPLETE",
                severity="high",
                title="Protected content served before MFA completed",
                what=(
                    "Login succeeded and an MFA step was presented, but a 2xx "
                    "non-login response presenting session material was served "
                    "before any MFA success in the capture."
                ),
                why=(
                    "The second factor had not been proven yet, so anyone with "
                    "only the password (or a stolen post-password session) "
                    "reached content the MFA step was meant to gate. A HAR "
                    "cannot show which routes the app intends to protect, so "
                    "read the listed entries as served before step-up finished."
                ),
                remediation=(
                    "Hold the post-password session at the MFA step: serve only "
                    "the MFA challenge and the assets it needs until an MFA "
                    "success, issue the fully authenticated session only then, "
                    "and rotate the session at MFA completion."
                ),
                evidence=[
                    f"login succeeded at entry {login_idx} "
                    f"({login_entry.method} {_display_path(login_entry.path)})"
                    " and an MFA step was presented after it",
                    *gap_evidence,
                ],
                entry_index=login_idx,
                har_index=login_entry.har_index,
                file_label=file_label,
            )
        )

    # --- JWT header/claims inspection (decode only) -------------------------
    # Sources: Authorization credentials presented in requests, tracked
    # session-cookie values presented or set, and token-shaped string
    # values issued in JSON response bodies. Values are
    # never shown; a token appears only as its fingerprint, with the header
    # alg, the payload claim names (not values), and the expiry state
    # relative to the HAR entry timestamp.
    jwt_meta = {
        "JWT_ALG_NONE": {
            "severity": "high",
            "title": "JWT declares alg none (no signature)",
            "what": "A JWT whose header alg is none was presented or issued in this capture.",
            "why": (
                "If the server accepts it, anyone can mint a token with "
                "arbitrary claims and no key knowledge. This capture only "
                "proves the token was presented or issued, and decoding a "
                "JWT here never verifies its signature."
            ),
            "remediation": (
                "Reject alg none tokens, pin the expected alg, and verify the "
                "signature with a trusted key. Find out why an unsigned token "
                "appears in the capture at all."
            ),
            "detail": "header alg is none, so the token claims no signature",
        },
        "JWT_MISSING_EXP": {
            "severity": "medium",
            "title": "JWT without an expiry (exp) claim",
            "what": "A JWT presented or issued in this capture carries no exp claim.",
            "why": (
                "Without exp the token has no built-in lifetime bound in the "
                "JWT itself; keeping it valid (or revoking it) depends "
                "entirely on server-side state the capture cannot show."
            ),
            "remediation": (
                "Issue short-lived access tokens with an exp claim and rotate "
                "or revoke them server-side; reject tokens without exp where "
                "the flow expects expiry."
            ),
            "detail": "the payload has no exp claim",
        },
        "JWT_EXPIRED": {
            "severity": "medium",
            "title": "JWT already expired at the capture entry time",
            "what": (
                "A JWT presented or issued in this capture has an exp at or "
                "before that HAR entry's timestamp."
            ),
            "why": (
                "An expired token should be rejected. If protected content "
                "was still served on that entry, expiry is not being "
                "enforced; if the token was issued already expired, the "
                "issuer clock or token lifetime is wrong."
            ),
            "remediation": (
                "Reject expired tokens (allow only a small clock-skew margin "
                "if any), fix the issuer clock or lifetime, and check what "
                "the capture shows happening to the expired token."
            ),
            "detail": "exp is at or before the timestamp of the entry listed below",
        },
    }
    jwt_seen: dict[tuple[str, str], dict] = {}

    def _note_jwt(
        code: str, token: str, header: dict, payload: dict, idx: int, source: str
    ) -> None:
        key = (code, fingerprint(token))
        agg = jwt_seen.setdefault(
            key,
            {
                "alg": str(header.get("alg", "")),
                "claim_names": sorted(str(k) for k in payload.keys()),
                "entries": [],  # type: ignore[var-annotated]
                "sources": [],
            },
        )
        if idx not in agg["entries"]:
            agg["entries"].append(idx)
        if source not in agg["sources"]:
            agg["sources"].append(source)

    for idx, item in enumerate(raw):
        entry = entries[idx]
        candidates: list[tuple[str, str]] = []
        if entry.authorization:
            credential = _authorization_credential(entry.authorization)
            if credential:
                candidates.append(("Authorization header", credential))
        for token_value in item.get("body_tokens") or []:
            candidates.append(("token-shaped JSON response value", token_value))
        for kind, _name, _fp, cookie_value in presented_tracked(idx):
            if kind == "cookie" and cookie_value:
                candidates.append(("session cookie", cookie_value))
        for cookie in entry.set_cookies:
            if cookie.name in tracked_names and cookie.value:
                candidates.append(("session cookie", cookie.value))
        seen_here: set[tuple[str, str]] = set()
        for source, token in candidates:
            if (source, token) in seen_here:
                continue
            seen_here.add((source, token))
            decoded = _decode_jwt(token)
            if decoded is None:
                continue
            header, payload = decoded
            if str(header.get("alg", "")).strip().lower() == "none":
                _note_jwt("JWT_ALG_NONE", token, header, payload, idx, source)
            if "exp" not in payload:
                _note_jwt("JWT_MISSING_EXP", token, header, payload, idx, source)
            else:
                exp = payload["exp"]
                if (
                    isinstance(exp, (int, float))
                    and not isinstance(exp, bool)
                    and entry.timestamp is not None
                ):
                    try:
                        expired = datetime.fromtimestamp(exp, tz=UTC) <= entry.timestamp
                    except (OverflowError, OSError, ValueError):
                        expired = False
                    if expired:
                        _note_jwt("JWT_EXPIRED", token, header, payload, idx, source)

    for (code, token_fp), agg in sorted(jwt_seen.items()):
        meta = jwt_meta[code]
        indices = agg["entries"]
        claim_names = ", ".join(_jwt_claim_name_display(name) for name in agg["claim_names"])
        evidence = [
            f"JWT fingerprint {token_fp} seen in "
            f"{'entry' if len(indices) == 1 else 'entries'} {indices} "
            f"via {', '.join(sorted(agg['sources']))}",
            f"header alg={_jwt_alg_display(agg['alg'])} (decode only; signature not verified)",
            f"claim names present: {claim_names or '(none)'} (claim values are not shown)",
            str(meta["detail"]),
        ]
        findings.append(
            _finding(
                code=code,
                severity=str(meta["severity"]),
                title=str(meta["title"]),
                what=str(meta["what"]),
                why=str(meta["why"]),
                remediation=str(meta["remediation"]),
                evidence=evidence,
                entry_index=indices[0] if indices else None,
                har_index=entries[indices[0]].har_index if indices else None,
                file_label=file_label,
            )
        )

    # --- redirect chains and post-auth landings ---------------------------
    # A chain is followed by URL, not by capture adjacency: browsers fetch
    # stylesheets and images between redirect hops, so the entry after a
    # 302 is often an asset, not the landing request. Index request URLs
    # once (bisect per hop keeps huge captures linearithmic), then walk
    # each hop to the earliest later entry for the resolved URL.
    by_url: dict[str, list[int]] = {}
    for pos, entry in enumerate(entries):
        by_url.setdefault(_strip_fragment(entry.url), []).append(pos)
    chains: list[list[int]] = []
    in_chain: set[int] = set()
    for start in range(len(entries)):
        if raw[start]["redirect"] is None or start in in_chain:
            continue
        chain = [start]
        in_chain.add(start)
        current = start
        while raw[current]["redirect"] is not None:
            target = _strip_fragment(raw[current]["redirect"]["resolved"])
            candidates = by_url.get(target, [])
            nxt: int | None = None
            for candidate in candidates[bisect.bisect_right(candidates, current) :]:
                if candidate not in in_chain:
                    nxt = candidate
                    break
            if nxt is None or raw[nxt]["redirect"] is None:
                break
            chain.append(nxt)
            in_chain.add(nxt)
            current = nxt
        chains.append(chain)

    redirect_kinds: dict[str, int] = {}
    for item in raw:
        if item["redirect"]:
            redirect_kinds[item["redirect"]["kind"]] = (
                redirect_kinds.get(item["redirect"]["kind"], 0) + 1
            )

    for chain in chains:
        auth_idx: int | None = None
        for pos in chain:
            if _is_auth_success(raw[pos]):
                auth_idx = pos
                break
        if auth_idx is None:
            # The auth response itself had no redirect (a 200 that sets the
            # session), and the first landing request redirects onward.
            # Associate only when that auth entry is the nearest preceding
            # non-asset entry, so an unrelated later redirect in the same
            # capture is not blamed on an old login.
            prev = chain[0] - 1
            while prev >= 0 and _is_static_asset(entries[prev]):
                prev -= 1
            if prev >= 0 and _is_auth_success(raw[prev]):
                auth_idx = prev
        if auth_idx is None:
            continue
        auth_entry = entries[auth_idx]
        hops = [raw[i]["redirect"] for i in chain]
        final = hops[-1]
        final_host = final["host"]
        # A protocol-relative hop counts only when it leaves the auth host;
        # "//app.example.test/dashboard" after login is still on-site.
        protocol_relative_external = any(
            h["kind"] == "protocol-relative" and h["host"] != auth_entry.host for h in hops
        )
        external = bool(final_host) and final_host != auth_entry.host
        malformed_hop = any(h["kind"] == "malformed" for h in hops)
        if not (external or protocol_relative_external):
            continue
        # Param-derived? Check the auth request's parameter values (never
        # printed beyond the parameter name) against the landing target.
        param_hits: list[str] = []
        all_params = auth_entry.query_params + auth_entry.post_params
        for pname, pvalue in all_params:
            if pname.lower() not in config.redirect_params:
                continue
            if _param_points_at(pvalue, auth_entry.url, final):
                param_hits.append(pname)
        if malformed_hop and not external and not param_hits:
            continue
        severity = "high" if param_hits else "medium"
        landing = final["resolved"]
        landing_display = _display_url(landing)
        evidence = [
            f"authentication succeeded at entry {auth_idx} "
            f"({auth_entry.method} {_display_path(auth_entry.path)})",
            f"redirect chain entries {chain} lands on {landing_display}",
        ]
        if protocol_relative_external:
            evidence.append("at least one hop used a protocol-relative Location (//host/...)")
        if param_hits:
            evidence.append(
                "redirect parameter(s) on the authentication request point at the landing target: "
                + ", ".join(sorted(set(param_hits)))
            )
        findings.append(
            _finding(
                code="POST_AUTH_EXTERNAL_REDIRECT",
                severity=severity,
                title="External redirect immediately after authentication",
                what=(
                    "The response chain after a successful authentication "
                    "leaves the application host."
                ),
                why=(
                    "A post-login redirect off-site is a classic open-redirect phishing "
                    "primitive: users trust the real login page, then land on a lookalike "
                    "site. If it comes from a request parameter, anyone can choose "
                    "where victims are sent."
                    if param_hits
                    else "A post-login redirect off-site may be legitimate (SSO, payment), "
                    "but it looks like an open redirect in traffic and must be confirmed "
                    "with the client. If it comes from a request parameter, anyone can choose "
                    "where victims are sent."
                ),
                remediation=(
                    "Allow-list post-login redirect targets to local paths (or configured partner "
                    "hosts); never reflect a redirect parameter into Location after login."
                ),
                evidence=evidence,
                entry_index=auth_idx,
                har_index=auth_entry.har_index,
                file_label=file_label,
            )
        )

    # --- per-entry hygiene rules ------------------------------------------
    # Cookie-attribute hygiene is aggregated per cookie name: a server that
    # sets the same cookie on every response would otherwise produce one
    # identical finding per entry.
    insecure_by_cookie: dict[str, list[int]] = {}
    no_httponly_by_cookie: dict[str, list[int]] = {}
    for idx, item in enumerate(raw):
        entry = entries[idx]
        # A parameter name alone is not a credential: require a non-empty
        # value before reporting it, and never report the same parameter
        # under both the password and token rules.
        valued_query_names = {
            name.lower() for name, value in entry.query_params if value.strip()
        }
        password_in_query = sorted(valued_query_names & config.password_param_names)
        if password_in_query:
            severity = "critical" if entry.scheme == "http" else "high"
            findings.append(
                _finding(
                    code="PASSWORD_IN_QUERY_STRING",
                    severity=severity,
                    title="Password parameter sent in the URL query string",
                    what=(
                        "Request entry "
                        f"{idx} ({entry.method} {_safe_display(entry.scheme)}://{_safe_display(entry.host)}"
                        f"{_display_path(entry.path)}) carries "
                        f"password-like query parameter(s): {', '.join(password_in_query)}."
                    ),
                    why=(
                        "Query strings land in logs, browser history, and Referer "
                        "headers. A password in a URL persists where a POST body never goes."
                    ),
                    remediation="Send credentials only in a POST body over TLS; never in the URL.",
                    evidence=[
                        f"entry {idx}: {entry.method} "
                        f"{_safe_display(entry.host)}{_display_path(entry.path)} "
                        f"query params: {', '.join(password_in_query)} (values not shown)"
                    ],
                    entry_index=idx,
                    har_index=entry.har_index,
                    file_label=file_label,
                )
            )
        token_in_query = sorted(
            (valued_query_names & TOKEN_IN_QUERY_NAMES) - set(password_in_query)
        )
        if token_in_query:
            findings.append(
                _finding(
                    code="AUTH_MATERIAL_IN_QUERY_STRING",
                    severity="high" if entry.scheme == "http" else "low",
                    title="Token/session parameter present in the URL query string",
                    what=(
                        f"Entry {idx} ({entry.method} {_display_path(entry.path)}) carries "
                        f"token-like query parameter(s): {', '.join(token_in_query)}."
                    ),
                    why=(
                        "URLs are logged and shared far more widely than headers. A token "
                        "in the query string tends to outlive the session it rode in on."
                    ),
                    remediation=(
                        "Move tokens to the Authorization header or an HttpOnly "
                        "cookie; keep URLs free of credentials."
                    ),
                    evidence=[
                        f"entry {idx}: {entry.method} "
                        f"{_safe_display(entry.host)}{_display_path(entry.path)} "
                        f"query parameter name(s): {', '.join(token_in_query)} (values not shown)"
                    ],
                    entry_index=idx,
                    har_index=entry.har_index,
                    file_label=file_label,
                )
            )
        for cookie in entry.set_cookies:
            if cookie.name not in tracked_names or cookie.value == "":
                continue
            # Loopback hosts are a trustworthy secure context and accept
            # Secure cookies over plain HTTP; a missing attribute on a
            # local development capture is not a finding.
            if "secure" not in cookie.attrs and not _is_loopback_host(entry.host):
                insecure_by_cookie.setdefault(cookie.name, []).append(idx)
            if "httponly" not in cookie.attrs:
                no_httponly_by_cookie.setdefault(cookie.name, []).append(idx)

    def _entry_list(indices: list[int]) -> str:
        shown = ", ".join(str(i) for i in indices[:10])
        if len(indices) > 10:
            shown += f" (+{len(indices) - 10} more)"
        return shown

    for cookie_name, indices in sorted(insecure_by_cookie.items()):
        first = indices[0]
        findings.append(
            _finding(
                code="SESSION_COOKIE_WITHOUT_SECURE",
                severity="medium",
                title="Session cookie set without the Secure attribute",
                what=f"Session cookie '{cookie_name}' was set without the Secure attribute.",
                why=(
                    "Without Secure, the browser will happily send that session over any HTTP "
                    "request to the host, where a network attacker can read or fixate it."
                ),
                remediation=(
                    "Set Secure (and HttpOnly) on session cookies and serve them only "
                    "over HTTPS (redirect HTTP to HTTPS with HSTS)."
                ),
                evidence=[
                    f"entries {_entry_list(indices)}: Set-Cookie for '{cookie_name}' "
                    "lacks the Secure attribute"
                ],
                entry_index=first,
                har_index=entries[first].har_index,
                file_label=file_label,
            )
        )
    for cookie_name, indices in sorted(no_httponly_by_cookie.items()):
        first = indices[0]
        findings.append(
            _finding(
                code="SESSION_COOKIE_WITHOUT_HTTPONLY",
                severity="low",
                title="Session cookie set without HttpOnly",
                what=f"Session cookie '{cookie_name}' was set without HttpOnly.",
                why=(
                    "Any XSS can read a non-HttpOnly session cookie straight "
                    "from document.cookie and replay it elsewhere."
                ),
                remediation=(
                    "Add HttpOnly to session cookies unless client script "
                    "genuinely needs to read them."
                ),
                evidence=[
                    f"entries {_entry_list(indices)}: Set-Cookie for '{cookie_name}' lacks HttpOnly"
                ],
                entry_index=first,
                har_index=entries[first].har_index,
                file_label=file_label,
            )
        )

    # --- login failure message inventory ----------------------------------
    failure_fps: dict[str, int] = {}
    failure_indices: list[int] = []
    for idx, item in enumerate(raw):
        if item["outcome"] == "failure" and item["event"] in {"login_attempt", "mfa_step"}:
            entry = entries[idx]
            body_fp = _failure_body_fingerprint(entry)
            if body_fp is not None:
                failure_fps[body_fp] = failure_fps.get(body_fp, 0) + 1
                failure_indices.append(idx)
    if len(failure_indices) >= 2 and len(failure_fps) >= 2:
        findings.append(
            _finding(
                code="LOGIN_FAILURE_MESSAGES_DIFFER",
                severity="low",
                title="Failed authentication responses are not uniform",
                what=(
                    f"{len(failure_indices)} failed login/MFA responses carry "
                    f"{len(failure_fps)} distinct normalized body fingerprints."
                ),
                why=(
                    "Different failure messages (for example 'user not found' vs 'wrong password') "
                    "let an attacker enumerate valid usernames. Normalized body fingerprints "
                    "(per-request CSRF values, request ids and timestamps removed) only prove "
                    "the messages differ; a human still has to read them."
                ),
                remediation=(
                    "Return one generic failure message and one timing profile for all credential "
                    "failures; verify with your own test accounts."
                ),
                evidence=[
                    "failure entries "
                    + ", ".join(str(i) for i in failure_indices)
                    + " with normalized body fingerprints "
                    + ", ".join(f"{fp} x{count}" for fp, count in sorted(failure_fps.items()))
                ],
                entry_index=failure_indices[0],
                har_index=entries[failure_indices[0]].har_index,
                file_label=file_label,
            )
        )

    # --- malformed input: one aggregated root finding ---------------------
    if malformed:
        shown = ", ".join(str(m.har_index) for m in malformed[:10])
        if len(malformed) > 10:
            shown += f" (+{len(malformed) - 10} more)"
        findings.append(
            _finding(
                code="MALFORMED_HAR_ENTRIES",
                severity="low",
                title=f"{len(malformed)} HAR entries could not be parsed",
                what=(
                    "Some entries lack a request/response object or a usable "
                    "URL and were excluded from the timeline."
                ),
                why="Excluded entries can hide auth events. The rest was still analyzed.",
                remediation=(
                    "Re-export the capture or trim corrupt entries before "
                    "analysis; treat timeline gaps with suspicion."
                ),
                evidence=[f"malformed HAR entry indices: {shown}"],
                entry_index=None,
                har_index=malformed[0].har_index,
                file_label=file_label,
            )
        )

    # --- timeline -----------------------------------------------------------
    timeline: list[dict] = []
    for idx, item in enumerate(raw):
        entry = entries[idx]
        presented = [
            {"kind": kind, "name": name, "fingerprint": fp}
            for kind, name, fp, _v in presented_tracked(idx)
        ]
        set_now = [
            {"name": cookie.name, "fingerprint": cookie.fingerprint}
            for cookie in entry.set_cookies
            if cookie.name in tracked_names and cookie.value != ""
        ]
        cleared = [
            cookie.name
            for cookie in entry.set_cookies
            if cookie.name in tracked_names and cookie.is_cleared(entry.timestamp)
        ]
        redirect = item["redirect"]
        timeline.append(
            {
                "index": idx,
                "har_index": entry.har_index,
                "time": entry.timestamp.isoformat() if entry.timestamp else None,
                "method": entry.method,
                "scheme": _safe_display(entry.scheme),
                "host": _safe_display(entry.host),
                "path": _display_path(entry.path),
                "query_params": sorted(
                    {_display_param_name(name) for name, _ in entry.query_params}
                ),
                "post_param_names": sorted(
                    {_display_param_name(name) for name, _ in entry.post_params}
                ),
                "status": entry.status,
                "event": item["event"],
                "outcome": item["outcome"],
                "display_event": item["display_event"],
                "session_presented": presented,
                "session_set": set_now,
                "session_cleared": cleared,
                "authorization_fingerprint": (
                    authorization_fingerprint(entry.authorization) if entry.authorization else None
                ),
                "redirect": (
                    {
                        "kind": redirect["kind"],
                        "host": _safe_display(redirect["host"]),
                        "path": _display_path(redirect["path"]),
                        "location": _display_url(redirect["resolved"]),
                    }
                    if redirect
                    else None
                ),
                "rotation": rotation_detail.get(idx, []),
                "error": entry.status is not None and entry.status >= 400,
                "auth_relevant": bool(
                    item["event"]
                    or presented
                    or set_now
                    or cleared
                    or redirect
                    or entry.authorization
                    or (entry.status is not None and entry.status >= 400)
                ),
            }
        )

    event_counts: dict[str, int] = {}
    for item in raw:
        label = item["display_event"] or item["event"] or "none"
        event_counts[label] = event_counts.get(label, 0) + 1
    status_classes: dict[str, int] = {}
    for entry in entries:
        if entry.status is None:
            continue
        klass = f"{entry.status // 100}xx"
        status_classes[klass] = status_classes.get(klass, 0) + 1

    summary = {
        "entries_total": len(entries) + len(malformed),
        "entries_parsed": len(entries),
        "entries_malformed": len(malformed),
        "events": event_counts,
        "rotations_observed": rotations["observed"],
        "rotations_not_rotated": rotations["not_rotated"],
        "rotations_unverifiable": rotations["unverifiable"],
        "tracked_session_cookies": sorted(tracked_names),
        "redirect_kinds": redirect_kinds,
        "status_classes": status_classes,
        "login_failure_bodies": len(failure_fps),
    }
    # Stable, readable ordering: functional findings by severity, then position.
    findings.sort(
        key=lambda f: (
            -SEVERITY_ORDER.get(f["severity"], 0),
            f["entry_index"] is None,
            f["entry_index"] or 0,
            f["code"],
        )
    )
    return {"file": file_label, "summary": summary, "timeline": timeline, "findings": findings}


def _strip_fragment(url: str) -> str:
    return url.split("#", 1)[0]


def _display_url(url: str) -> str:
    """Scheme/host/path only. Query values never reach output.

    Every fallback path also goes through urlsplit components: echoing
    the raw string here would put query-string secrets (the very thing
    this tool redacts) into reports.
    """
    try:
        parsed = urlsplit(url)
    except ValueError:
        return "[malformed URL]"
    query_names = sorted(
        {
            _display_param_name(part.split("=", 1)[0])
            for part in parsed.query.split("&")
            if part
        }
    )
    suffix = f"?{','.join(query_names)}" if query_names else ""
    path = _display_path(parsed.path or "/")
    if parsed.hostname:
        prefix = f"{_safe_display(parsed.scheme)}://" if parsed.scheme else "//"
        return f"{prefix}{_safe_display(parsed.hostname)}{path}{suffix}"
    return f"{path}{suffix}"


def _param_points_at(value: str, base_url: str, final: dict) -> bool:
    candidate = value.strip().replace("\\", "/")
    if not candidate:
        return False
    try:
        resolved = urljoin(base_url, candidate)
        parsed = urlsplit(resolved)
    except ValueError:
        return False
    host = (parsed.hostname or "").lower()
    path = parsed.path or "/"
    # Both host and path must match: a same-path local redirect parameter
    # (next=/dashboard) does not point at an off-site landing with that
    # path, and a same-host parameter for a different path is not the
    # landing target either.
    if host and final.get("host") and host == final["host"] and path == (final.get("path") or "/"):
        return True
    return _strip_fragment(resolved) == _strip_fragment(final.get("resolved", ""))


def analyze_file(path: Path, config: ClassifierConfig) -> dict:
    entries, malformed = load_har(path)
    return analyze_entries(entries, malformed, config, path.name)
