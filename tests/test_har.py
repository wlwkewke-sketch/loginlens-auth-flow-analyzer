"""Parser and classifier unit tests on synthetic input."""

import base64
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from loginlens.analyze import classify_redirect
from loginlens.classify import (
    ClassifierConfig,
    EventFacts,
    is_non_session_cookie_name,
    is_session_cookie_name,
    is_tracked_cookie_name,
    keyword_category,
)
from loginlens.har import (
    Entry,
    MalformedEntry,
    authorization_fingerprint,
    fingerprint,
    parse_cookie_header,
    parse_entry,
    parse_set_cookie,
    parse_timestamp,
    split_set_cookie_header,
)


def test_split_set_cookie_header_keeps_expires_comma():
    combined = (
        "session=abc; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0, theme=dark; Path=/"
    )
    parts = split_set_cookie_header(combined)
    assert len(parts) == 2
    first = parse_set_cookie(parts[0])
    assert first is not None
    assert first.name == "session"
    assert first.attrs["expires"] == "Thu, 01 Jan 1970 00:00:00 GMT"
    assert first.attrs["max-age"] == "0"
    second = parse_set_cookie(parts[1])
    assert second is not None and second.name == "theme"


def test_parse_set_cookie_quoted_value_and_flags():
    cookie = parse_set_cookie('session="a,b=c"; Path=/; Secure; HttpOnly')
    assert cookie is not None
    assert cookie.value == "a,b=c"
    assert "secure" in cookie.attrs
    assert "httponly" in cookie.attrs


def test_parse_cookie_header_skips_junk():
    assert parse_cookie_header("a=1; broken; b=two=2; =empty-name") == [("a", "1"), ("b", "two=2")]


def test_json_post_body_yields_field_names_only():
    raw = {
        "startedDateTime": "2026-01-01T00:00:00Z",
        "request": {
            "method": "POST",
            "url": "https://api.example.test/api/auth/login",
            "headers": [],
            "cookies": [],
            "queryString": [],
            "postData": {
                "mimeType": "application/json",
                "text": '{"username": "alice", "password": "SECRET-body-pw"}',
            },
        },
        "response": {"status": 200, "headers": [], "cookies": [], "content": {"text": "{}"}},
    }
    entry = parse_entry(raw, 0)
    assert isinstance(entry, Entry)
    assert entry.post_params == [("username", ""), ("password", "")]
    assert all("SECRET" not in name for name, _ in entry.post_params)


def test_fingerprint_stable_and_empty_special():
    assert fingerprint("x") == fingerprint("x")
    assert fingerprint("x") != fingerprint("y")
    assert fingerprint("") == "EMPTY"
    assert "x" not in fingerprint("x-long-secret-value")


def test_redirect_classification_kinds():
    base = "https://app.example.test/login"
    assert classify_redirect(base, "/dashboard")["kind"] == "relative"
    assert classify_redirect(base, "https://app.example.test/home")["kind"] == "same-host"
    assert classify_redirect(base, "https://evil.example.test/phish")["kind"] == "external"
    proto = classify_redirect(base, "//evil.example.test/phish")
    assert proto["kind"] == "protocol-relative"
    assert proto["host"] == "evil.example.test"
    assert classify_redirect(base, None) is None
    assert classify_redirect(base, "http://[bad")["kind"] == "malformed"


def test_redirect_classification_scheme_tricks():
    base = "https://app.example.test/login"
    # Browsers skip the slashes after a special scheme entirely.
    no_slashes = classify_redirect(base, "https:evil.example.test/phish")
    assert no_slashes["kind"] == "external"
    assert no_slashes["host"] == "evil.example.test"
    many_slashes = classify_redirect(base, "///evil.example.test/phish")
    assert many_slashes["kind"] == "protocol-relative"
    assert many_slashes["host"] == "evil.example.test"
    assert many_slashes["resolved"] == "https://evil.example.test/phish"
    # Non-HTTP schemes are not off-site hosts.
    assert classify_redirect(base, "javascript:alert(1)")["kind"] == "malformed"
    assert classify_redirect(base, "data:text/html;base64,AAAA")["kind"] == "malformed"
    tabbed = classify_redirect(base, "https:\t//evil.example.test/phish")
    assert tabbed["kind"] == "external" and tabbed["host"] == "evil.example.test"


def test_keyword_category_anchored():
    assert keyword_category("/login") == "login"
    assert keyword_category("/auth/signin") == "login"
    assert keyword_category("/login.php") == "login"
    assert keyword_category("/catalog") is None
    assert keyword_category("/prologin") is None
    assert keyword_category("/users/login-profile") == "login"
    assert keyword_category("/logout") == "logout"
    assert keyword_category("/mfa/verify") == "mfa"
    assert keyword_category("/account/password/reset") == "password_reset"
    assert keyword_category("/forgot-password") == "password_reset"
    assert keyword_category("/api/token/refresh") == "refresh"
    assert keyword_category("/oauth/callback") == "sso_callback"
    assert keyword_category("/dashboard") is None
    # Concatenated reset forms and percent-encoded segments still classify.
    assert keyword_category("/resetpassword.html") == "password_reset"
    assert keyword_category("/forgotpassword.html") == "password_reset"
    assert keyword_category("/%6cogin") == "login"


def test_session_cookie_name_matching():
    config = ClassifierConfig()
    assert is_session_cookie_name("session", config)[0]
    assert is_session_cookie_name("PHPSESSID", config)[0]
    assert is_session_cookie_name("session_id", config)[0]
    assert is_session_cookie_name("connect.sid", config)[0]
    assert is_session_cookie_name("X-Auth-Token", config)[0]
    # Anchored: a name that merely contains the letters is not session-like.
    assert not is_session_cookie_name("mysessiondata", config)[0]
    assert not is_session_cookie_name("theme", config)[0]
    assert not is_session_cookie_name("sidereal", config)[0]


def test_exact_path_override_beats_keywords():
    config = ClassifierConfig(login_paths={"/sso/signin"})
    assert config.exact_category("/sso/signin") == "login"
    assert config.exact_category("/sso/SignIn/") == "login"
    assert config.exact_category("/sso/signin/extra") is None


def test_login_outcome_needs_evidence():
    from loginlens.classify import classify_event

    config = ClassifierConfig()
    base = dict(
        method="POST",
        path="/login",
        status=200,
        sets_session_cookie=False,
        has_password_field=True,
        redirect_path=None,
        tokens_issued=False,
    )
    # Bare 200 with no evidence: unknown, not a success.
    assert classify_event(EventFacts(**base), config) == ("login_attempt", "unknown")
    assert classify_event(EventFacts(**{**base, "sets_session_cookie": True}), config) == (
        "login_attempt",
        "success",
    )
    assert classify_event(EventFacts(**{**base, "status": 401}), config) == (
        "login_attempt",
        "failure",
    )
    assert classify_event(EventFacts(**{**base, "redirect_path": "/dashboard"}), config) == (
        "login_attempt",
        "success",
    )
    # Redirect back to the login page is not a success.
    assert classify_event(EventFacts(**{**base, "redirect_path": "/login"}), config) == (
        "login_attempt",
        "unknown",
    )
    # A bounce back to the login page that sets a fresh anonymous cookie
    # is not a success, and an explicit false status key beats that cookie.
    assert classify_event(
        EventFacts(
            **{**base, "status": 302, "sets_session_cookie": True, "redirect_path": "/login"}
        ),
        config,
    ) == ("login_attempt", "unknown")
    assert classify_event(
        EventFacts(**{**base, "sets_session_cookie": True, "explicit_failure": True}),
        config,
    ) == ("login_attempt", "failure")
    assert classify_event(
        EventFacts(
            **{
                **base,
                "sets_session_cookie": True,
                "explicit_failure": True,
                "tokens_issued": True,
            }
        ),
        config,
    ) == ("login_attempt", "success")
    # Status 0 (request unavailable in some exports) is not a success.
    assert classify_event(
        EventFacts(**{**base, "status": 0, "sets_session_cookie": True}), config
    ) == ("login_attempt", "unknown")
    # GET on the login page is a page view, not an attempt.
    get_page = EventFacts(**{**base, "method": "GET", "has_password_field": False})
    assert classify_event(get_page, config) == ("login_page", None)
    # Configured SPA evidence counts, but a 4xx still wins over it.
    assert classify_event(EventFacts(**{**base, "success_evidence": True}), config) == (
        "login_attempt",
        "success",
    )
    assert classify_event(
        EventFacts(**{**base, "success_evidence": True, "status": 401}), config
    ) == ("login_attempt", "failure")


def test_newline_joined_set_cookie_headers():
    # Firefox joins repeated Set-Cookie headers into one value with newlines.
    combined = "session=abc; Path=/; Secure; HttpOnly\ntheme=dark; Path=/"
    parts = split_set_cookie_header(combined)
    assert len(parts) == 2
    first = parse_set_cookie(parts[0])
    assert first is not None
    assert first.name == "session"
    assert "secure" in first.attrs
    assert "httponly" in first.attrs
    assert "httponly\ntheme" not in first.attrs
    second = parse_set_cookie(parts[1])
    assert second is not None and second.name == "theme"
    crlf = split_set_cookie_header("a=1; Path=/\r\nb=2; Path=/")
    assert [parse_set_cookie(p).name for p in crlf] == ["a", "b"]


def test_split_set_cookie_header_respects_quoted_commas():
    combined = 'session="a,b=c"; Path=/; Secure, theme=dark; Path=/'
    parts = split_set_cookie_header(combined)
    assert len(parts) == 2
    first = parse_set_cookie(parts[0])
    assert first is not None and first.value == "a,b=c"
    second = parse_set_cookie(parts[1])
    assert second is not None and second.name == "theme"


def test_header_shapes_dict_and_pairs():
    raw = {
        "request": {
            "method": "GET",
            "url": "https://app.example.test/login",
            "headers": {"Cookie": "session=S1; theme=dark"},
            "cookies": [],
            "queryString": [],
        },
        "response": {
            "status": "200",
            "headers": [["Set-Cookie", "session=S2; Path=/; Secure; HttpOnly"]],
            "cookies": [],
            "content": {"text": "login"},
        },
    }
    entry = parse_entry(raw, 0)
    assert isinstance(entry, Entry)
    assert entry.presented_cookies == [("session", "S1"), ("theme", "dark")]
    assert entry.status == 200
    assert [(c.name, c.value) for c in entry.set_cookies] == [("session", "S2")]


def test_cookies_array_merges_with_headers_without_duplicates():
    raw = {
        "request": {
            "method": "GET",
            "url": "https://app.example.test/dashboard",
            "headers": [{"name": "Cookie", "value": "session=S1"}],
            "cookies": [
                {"name": "session", "value": "S1"},
                {"name": "theme", "value": "dark"},
            ],
            "queryString": [],
        },
        "response": {
            "status": 200,
            "headers": [{"name": "Set-Cookie", "value": "session=S2; Path=/"}],
            "cookies": [
                {
                    "name": "session",
                    "value": "S2",
                    "httpOnly": True,
                    "secure": True,
                    "expires": 4102444800,
                    "maxAge": 3600,
                    "sameSite": "Lax",
                },
                {"name": "prefs", "value": "compact"},
            ],
            "content": {"text": "home"},
        },
    }
    entry = parse_entry(raw, 0)
    assert isinstance(entry, Entry)
    assert entry.presented_cookies == [("session", "S1"), ("theme", "dark")]
    assert [(c.name, c.value) for c in entry.set_cookies] == [
        ("session", "S2"),
        ("prefs", "compact"),
    ]
    merged = entry.set_cookies[0]
    assert "httponly" in merged.attrs
    assert "secure" in merged.attrs
    assert merged.attrs["max-age"] == "3600"


def test_cookies_array_numeric_expiry_and_clearing():
    raw = {
        "request": {
            "method": "POST",
            "url": "https://app.example.test/logout",
            "headers": [],
            "cookies": [],
            "queryString": [],
        },
        "response": {
            "status": 302,
            "headers": [],
            "cookies": [
                {"name": "session", "value": "S1", "expires": 0},
                {"name": "theme", "value": "dark", "maxAge": 0},
            ],
            "content": {"text": ""},
        },
    }
    entry = parse_entry(raw, 0)
    assert isinstance(entry, Entry)
    now = datetime(2026, 1, 1, tzinfo=UTC)
    by_name = {c.name: c for c in entry.set_cookies}
    assert by_name["session"].is_cleared(now)
    assert by_name["theme"].is_cleared(now)


def test_non_session_cookie_names_excluded():
    config = ClassifierConfig()
    for name in ("_ga", "csrftoken", "XSRF-TOKEN", "csrf_token", "AWSALB", "theme", "_fbp"):
        assert is_non_session_cookie_name(name), name
        assert not is_tracked_cookie_name(name, config), name
    for name in ("session", "PHPSESSID", "connect.sid", "mysessiondata"):
        assert not is_non_session_cookie_name(name), name
    # An explicit session-cookie entry wins over the exclusion list.
    explicit = ClassifierConfig(session_cookie_names={"csrftoken"})
    assert is_tracked_cookie_name("csrftoken", explicit)


def test_base64_response_content_is_decoded():
    body = base64.b64encode(b'{"token": "abc123"}').decode()
    raw = {
        "request": {
            "method": "POST",
            "url": "https://api.example.test/api/auth/login",
            "headers": [],
            "cookies": [],
            "queryString": [],
        },
        "response": {
            "status": 200,
            "headers": [],
            "cookies": [],
            "content": {"text": body, "encoding": "base64"},
        },
    }
    entry = parse_entry(raw, 0)
    assert isinstance(entry, Entry)
    assert entry.response_json_keys() == {"token"}


def test_backslash_protocol_relative_redirect_classified_external():
    base = "https://app.example.test/login"
    proto = classify_redirect(base, "/\\evil.example.test/phish")
    assert proto["kind"] == "protocol-relative"
    assert proto["host"] == "evil.example.test"


def test_deep_nested_response_json_is_none_not_crash():
    raw = {
        "request": {
            "method": "POST",
            "url": "https://api.example.test/api/auth/login",
            "headers": [],
            "cookies": [],
            "queryString": [],
        },
        "response": {
            "status": 200,
            "headers": [],
            "cookies": [],
            "content": {"text": '{"a":' * 4000 + "1" + "}" * 4000},
        },
    }
    entry = parse_entry(raw, 0)
    assert isinstance(entry, Entry)
    assert entry.response_json() is None
    assert entry.response_json_keys() == set()


def test_quoted_semicolon_in_cookie_value():
    cookie = parse_set_cookie('session="a;b=c"; Path=/; Secure')
    assert cookie is not None
    assert cookie.value == "a;b=c"
    assert "secure" in cookie.attrs
    assert parse_cookie_header('session="a;b"; theme=dark') == [
        ("session", "a;b"),
        ("theme", "dark"),
    ]


def test_authorization_fingerprint_ignores_scheme_case_and_spacing():
    assert authorization_fingerprint("Bearer TOK") == authorization_fingerprint("bearer TOK")
    assert authorization_fingerprint("Bearer TOK") == authorization_fingerprint("BEARER  TOK")
    assert authorization_fingerprint("Bearer TOK") != authorization_fingerprint("Bearer OTHER")
    assert authorization_fingerprint("Bearer TOK") != authorization_fingerprint("Basic TOK")


def test_status_out_of_range_and_surrogate_url():
    def raw_with(status, url="https://app.example.test/login"):
        return {
            "request": {"method": "GET", "url": url, "headers": [], "cookies": []},
            "response": {"status": status, "headers": [], "cookies": [], "content": {"text": "x"}},
        }

    for status in (0, 99, 999, "0"):
        entry = parse_entry(raw_with(status), 0)
        assert isinstance(entry, Entry) and entry.status is None, status
    entry = parse_entry(raw_with(200), 0)
    assert isinstance(entry, Entry) and entry.status == 200
    bad = parse_entry(raw_with(200, "https://app.example.test/caf\ud800/login"), 1)
    assert isinstance(bad, MalformedEntry)


def test_keyword_category_oauth_oidc_saml_and_bare_auth_endpoints():
    assert keyword_category("/oauth/token") == "token_endpoint"
    assert keyword_category("/oauth2/token") == "token_endpoint"
    assert keyword_category("/oauth2/v2.0/token") == "token_endpoint"
    assert keyword_category("/connect/token") == "token_endpoint"
    assert keyword_category("/token") == "token_endpoint"
    assert keyword_category("/api/token") == "token_endpoint"
    assert keyword_category("/api/token/refresh") == "refresh"
    assert keyword_category("/authorize") == "authorize"
    assert keyword_category("/oauth/authorize") == "authorize"
    assert keyword_category("/oauth2/authorize") == "authorize"
    assert keyword_category("/connect/authorize") == "authorize"
    assert keyword_category("/login/callback") == "sso_callback"
    assert keyword_category("/sso/callback") == "sso_callback"
    assert keyword_category("/auth/callback/google") == "sso_callback"
    assert keyword_category("/saml/acs") == "sso_callback"
    assert keyword_category("/auth") == "login"
    assert keyword_category("/api/auth") == "login"
    assert keyword_category("/api/auth/session") is None
    assert keyword_category("/api/auth/me") is None
    assert keyword_category("/oauth/login") == "login"
    assert keyword_category("/users/sign_in") == "login"
    assert keyword_category("/sign-in") == "login"
    assert keyword_category("/log-in") == "login"
    assert keyword_category("/sign-out") == "logout"
    assert keyword_category("/log-out") == "logout"
    assert keyword_category("/api/authenticate") == "login"
    assert keyword_category("/login/oauth2/code/google") == "sso_callback"
    assert keyword_category("/users/sign_up") is None
    # A bare or payment callback does not name an auth protocol.
    assert keyword_category("/callback") is None
    assert keyword_category("/payment/callback") is None
    assert keyword_category("/api/callback") is None


def test_token_endpoint_and_authorize_outcomes():
    from loginlens.classify import classify_event

    config = ClassifierConfig()
    base = dict(
        method="POST",
        path="/connect/token",
        status=200,
        sets_session_cookie=False,
        has_password_field=True,
        redirect_path=None,
        tokens_issued=True,
    )
    assert classify_event(EventFacts(**base), config) == ("token_endpoint", "success")
    # The same path carrying a refresh grant is a refresh, not a fresh login.
    assert classify_event(
        EventFacts(**{**base, "is_refresh_grant": True}), config
    ) == ("token_refresh", "success")
    authorize = EventFacts(
        method="GET",
        path="/oauth/authorize",
        status=302,
        sets_session_cookie=True,
        has_password_field=False,
        redirect_path="/login",
        tokens_issued=False,
    )
    assert classify_event(authorize, config) == ("authorize_request", None)


def test_redirect_to_external_login_page_is_not_success():
    from loginlens.classify import classify_event

    config = ClassifierConfig()
    facts = EventFacts(
        method="POST",
        path="/login",
        status=302,
        sets_session_cookie=True,
        has_password_field=True,
        redirect_path="/login",
        tokens_issued=False,
        redirect_to_login=False,
    )
    # The anonymous cookie set on the bounce to sign-in (here at an IdP)
    # must not be read as login success evidence.
    assert classify_event(facts, config) == ("login_attempt", "unknown")


def test_logout_and_reset_honor_explicit_false():
    from loginlens.classify import classify_event

    config = ClassifierConfig()
    logout = EventFacts(
        method="POST",
        path="/logout",
        status=200,
        sets_session_cookie=False,
        has_password_field=False,
        redirect_path=None,
        tokens_issued=False,
        explicit_failure=True,
    )
    assert classify_event(logout, config) == ("logout", "failure")


def test_parse_timestamp_overflow_is_none_not_a_crash():
    assert parse_timestamp("0001-01-01T00:00:00+14:00") is None
    assert parse_timestamp("9999-12-31T23:59:59-14:00") is None


def test_querystring_array_supplies_value_when_url_is_blank():
    raw = {
        "request": {
            "method": "GET",
            "url": "https://app.example.test/login?password=",
            "headers": [],
            "cookies": [],
            "queryString": [{"name": "password", "value": "SECRET-from-array"}],
        },
        "response": {"status": 200, "headers": [], "cookies": [], "content": {"text": "x"}},
    }
    entry = parse_entry(raw, 0)
    assert isinstance(entry, Entry)
    assert ("password", "SECRET-from-array") in entry.query_params


def test_config_rejects_undocumented_spa_alias_keys(tmp_path):
    from loginlens.classify import load_config

    config_path = tmp_path / "alias.json"
    config_path.write_text(
        json.dumps({"spa_success_statuses": [200]}), encoding="utf-8"
    )
    with pytest.raises(ValueError, match="unknown keys"):
        load_config(config_path)


def test_non_session_names_cover_antiforgery_and_preferences():
    for name in (
        ".AspNetCore.Antiforgery.CfDj8abc",
        "__RequestVerificationToken",
        "ui_lang",
        "prefs_dark",
        "bm_sz",
        "datadome",
    ):
        assert is_non_session_cookie_name(name), name


def test_config_binary_file_is_a_clean_value_error(tmp_path):
    from loginlens.classify import load_config

    config_path = tmp_path / "bin.json"
    config_path.write_bytes(b"\xff\xfe{}")
    with pytest.raises(ValueError, match="not valid UTF-8"):
        load_config(config_path)


def test_har_path_object_is_accepted(tmp_path):
    from loginlens.har import load_har

    har_path = Path(tmp_path) / "tiny.har"
    har_path.write_text(
        json.dumps(
            {
                "log": {
                    "entries": [
                        {
                            "request": {
                                "method": "GET",
                                "url": "https://app.example.test/login",
                                "headers": [],
                                "cookies": [],
                            },
                            "response": {
                                "status": 200,
                                "headers": [],
                                "cookies": [],
                                "content": {"text": "login"},
                            },
                        }
                    ]
                }
            }
        ),
        encoding="utf-8",
    )
    entries, malformed = load_har(har_path)
    assert len(entries) == 1 and malformed == []


def test_logon_authentication_and_endsession_vocabulary():
    assert keyword_category("/logon") == "login"
    assert keyword_category("/Account/LogOn") == "login"
    assert keyword_category("/authentication") == "login"
    assert keyword_category("/api/authentication") == "login"
    assert keyword_category("/connect/endsession") == "logout"
    assert keyword_category("/endsession") == "logout"
    assert keyword_category("/end-session") == "logout"
    assert keyword_category("/end_session") == "logout"


def test_added_vocabulary_leaves_ordinary_paths_unclassified():
    # Only whole anchored tokens count: longer words that merely contain
    # one of the new tokens, and ordinary asset paths, stay unclassified.
    assert keyword_category("/catalog") is None
    assert keyword_category("/prologin") is None
    assert keyword_category("/prologon") is None
    assert keyword_category("/proauthentication") is None
    assert keyword_category("/static") is None
    assert keyword_category("/static/theme.css") is None
    assert keyword_category("/static/help.js") is None
    assert keyword_category("/session") is None
    assert keyword_category("/end") is None


def test_hyphenated_and_underscore_token_cookie_names_tracked_theme_not():
    config = ClassifierConfig()
    for name in (
        "access-token",
        "refresh-token",
        "refresh_token",
        "refreshtoken",
        "refreshToken",
        "id-token",
        "id_token",
        "idtoken",
        "idToken",
    ):
        assert is_tracked_cookie_name(name, config), name
    assert not is_tracked_cookie_name("theme", config)
    assert not is_tracked_cookie_name("theme_token", config)


def test_blank_location_falls_back_to_redirect_url():
    raw = {
        "request": {
            "method": "POST",
            "url": "https://app.example.test/login",
            "headers": [],
            "cookies": [],
        },
        "response": {
            "status": 302,
            "headers": [{"name": "Location", "value": "  "}],
            "cookies": [],
            "content": {"text": ""},
            "redirectURL": "https://evil.example.test/phish",
        },
    }
    entry = parse_entry(raw, 0)
    assert isinstance(entry, Entry)
    assert entry.location == "https://evil.example.test/phish"


def test_urlencoded_post_text_without_mime_type_is_parsed():
    raw = {
        "request": {
            "method": "POST",
            "url": "https://api.example.test/connect/token",
            "headers": [],
            "cookies": [],
            "postData": {
                "text": "grant_type=refresh_token&refresh_token=SECRET-refresh-1"
            },
        },
        "response": {"status": 200, "headers": [], "cookies": [], "content": {"text": "{}"}},
    }
    entry = parse_entry(raw, 0)
    assert isinstance(entry, Entry)
    assert ("grant_type", "refresh_token") in entry.post_params
    assert ("refresh_token", "SECRET-refresh-1") in entry.post_params
