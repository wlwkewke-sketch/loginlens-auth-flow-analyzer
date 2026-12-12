"""End-to-end tests on synthetic HAR fixtures and through the CLI."""

import base64
import json
from pathlib import Path

import pytest

from loginlens.analyze import analyze_entries, analyze_file
from loginlens.classify import ClassifierConfig, load_config
from loginlens.cli import main
from loginlens.har import Entry, MalformedEntry, parse_entry

FIXTURES = Path(__file__).parent / "fixtures"
SECRETS = [
    "SECRET-preauth-session-1",
    "SECRET-postlogin-session-2",
    "SECRET-postmfa-session-3",
    "SECRET-password-alice",
    "SECRET-same-session-value",
    "SECRET-pw-in-url",
    "SECRET-pw-bob",
    "SECRET-bearer-token-1",
    "SECRET-malformed-pre-1",
    "SECRET-malformed-post-2",
    "SECRET-example-before-1",
    "SECRET-example-password",
]


def codes(report):
    return [finding["code"] for finding in report["findings"]]


def har_entry(
    method,
    url,
    *,
    status=200,
    req_headers=None,
    resp_headers=None,
    req_cookies=None,
    resp_cookies=None,
    body="",
    post=None,
):
    request = {
        "method": method,
        "url": url,
        "headers": req_headers or [],
        "cookies": req_cookies or [],
        "queryString": [],
    }
    if post is not None:
        request["postData"] = post
    return {
        "request": request,
        "response": {
            "status": status,
            "headers": resp_headers or [],
            "cookies": resp_cookies or [],
            "content": {"mimeType": "text/html", "text": body},
            "redirectURL": "",
        },
    }


def report_from(entries, config=None):
    parsed: list[Entry] = []
    malformed: list[MalformedEntry] = []
    for index, raw_entry in enumerate(entries):
        result = parse_entry(raw_entry, index)
        if isinstance(result, Entry):
            parsed.append(result)
        else:
            malformed.append(result)
    return analyze_entries(parsed, malformed, config or ClassifierConfig(), "probe.har")


def cookie_header(value):
    return [{"name": "Cookie", "value": value}]


def set_cookie_header(value):
    return [{"name": "Set-Cookie", "value": value}]


def login_post(url="https://app.example.test/login", **kwargs):
    kwargs.setdefault(
        "post",
        {
            "mimeType": "application/x-www-form-urlencoded",
            "params": [{"name": "password", "value": "SECRET-pw"}],
        },
    )
    return har_entry("POST", url, **kwargs)


def test_healthy_flow_rotates_and_clears():
    report = analyze_file(FIXTURES / "healthy.har", ClassifierConfig())
    assert codes(report) == []
    summary = report["summary"]
    assert summary["rotations_observed"] == 2
    assert summary["rotations_not_rotated"] == 0
    events = [item["display_event"] for item in report["timeline"]]
    assert "login_success" in events
    assert "mfa_success" in events
    logout = [item for item in report["timeline"] if item["event"] == "logout"][0]
    assert logout["session_cleared"] == ["session"]


def test_flawed_flow_flags_each_problem_once():
    report = analyze_file(FIXTURES / "flawed.har", ClassifierConfig())
    found = codes(report)
    assert found.count("AUTH_SESSION_NOT_ROTATED") == 1
    assert found.count("POST_AUTH_EXTERNAL_REDIRECT") == 1
    assert found.count("SESSION_REUSED_AFTER_LOGOUT") == 1
    assert found.count("PASSWORD_IN_QUERY_STRING") == 1
    assert found.count("LOGIN_FAILURE_MESSAGES_DIFFER") == 1
    assert found.count("SESSION_COOKIE_WITHOUT_SECURE") == 1
    assert found.count("SESSION_COOKIE_WITHOUT_HTTPONLY") == 1
    severities = {finding["code"]: finding["severity"] for finding in report["findings"]}
    assert severities["PASSWORD_IN_QUERY_STRING"] == "critical"  # over plain HTTP
    assert severities["AUTH_SESSION_NOT_ROTATED"] == "high"
    assert severities["POST_AUTH_EXTERNAL_REDIRECT"] == "high"  # param-derived
    # Reuse after logout subsumes the does-not-clear hygiene finding.
    assert "LOGOUT_DOES_NOT_CLEAR_SESSION_COOKIE" not in found


def test_bearer_token_tracked_like_a_session_cookie():
    report = analyze_file(FIXTURES / "bearer.har", ClassifierConfig())
    assert codes(report) == ["AUTH_SESSION_NOT_ROTATED", "SESSION_REUSED_AFTER_LOGOUT"]
    evidence = " ".join(report["findings"][0]["evidence"])
    assert "authorization" in evidence
    assert "Authorization" in evidence


def test_malformed_entries_one_root_finding_and_rest_analyzed():
    report = analyze_file(FIXTURES / "malformed.har", ClassifierConfig())
    summary = report["summary"]
    assert summary["entries_total"] == 4
    assert summary["entries_parsed"] == 2
    assert summary["entries_malformed"] == 2
    assert codes(report) == ["MALFORMED_HAR_ENTRIES"]
    # The valid login in the same file still produced a rotation observation.
    assert summary["rotations_observed"] == 1
    assert len(report["timeline"]) == 2


def test_empty_har_is_clean():
    report = analyze_file(FIXTURES / "empty.har", ClassifierConfig())
    assert report["summary"]["entries_total"] == 0
    assert codes(report) == []


def test_no_secret_value_ever_in_output(capsys):
    for fixture in ("healthy.har", "flawed.har", "bearer.har", "malformed.har", "example.har"):
        for extra in ([], ["--json"], ["--markdown"]):
            capsys.readouterr()
            main([str(FIXTURES / fixture), *extra])
            captured = capsys.readouterr()
            blob = captured.out + captured.err
            for secret in SECRETS:
                assert secret not in blob, f"{secret} leaked for {fixture} {extra}"


def test_cli_exit_codes_and_json_shape(capsys):
    assert main([str(FIXTURES / "healthy.har")]) == 0
    capsys.readouterr()
    assert main([str(FIXTURES / "flawed.har")]) == 1
    capsys.readouterr()
    assert main([str(FIXTURES / "healthy.har"), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["tool"] == "loginlens"
    assert payload["summary"] == {"files": 1, "findings": 0}
    assert payload["files"][0]["summary"]["rotations_observed"] == 2


def test_cli_fail_on_threshold(capsys):
    # malformed.har carries only a LOW finding.
    assert main([str(FIXTURES / "malformed.har"), "--fail-on", "medium"]) == 0
    capsys.readouterr()
    assert main([str(FIXTURES / "malformed.har"), "--fail-on", "low"]) == 1
    capsys.readouterr()
    assert main([str(FIXTURES / "malformed.har"), "--fail-on", "never"]) == 0
    capsys.readouterr()


def test_cli_rejects_missing_and_non_har_files(capsys):
    assert main([str(FIXTURES / "does-not-exist.har")]) == 2
    capsys.readouterr()
    assert main([str(FIXTURES / "healthy.har"), "--json", "--markdown"]) == 2
    capsys.readouterr()


def test_cli_rejects_non_har_json(tmp_path, capsys):
    junk = tmp_path / "junk.har"
    junk.write_text('{"not": "har"}', encoding="utf-8")
    assert main([str(junk)]) == 2
    bad = tmp_path / "bad.har"
    bad.write_text("{nope", encoding="utf-8")
    assert main([str(bad)]) == 2
    capsys.readouterr()


def test_config_file_overrides_and_validation(tmp_path):
    config_path = tmp_path / "cfg.json"
    config_path.write_text(
        json.dumps(
            {
                "login_paths": ["/sso/signin"],
                "session_cookie_names": ["customsess"],
                "redirect_params": ["dest"],
            }
        ),
        encoding="utf-8",
    )
    config = load_config(config_path)
    assert config.exact_category("/sso/signin") == "login"
    from loginlens.classify import is_session_cookie_name

    assert is_session_cookie_name("CustomSess", config)[0]

    bad_path = tmp_path / "bad.json"
    bad_path.write_text(json.dumps({"login_path": ["/x"]}), encoding="utf-8")
    with pytest.raises(ValueError, match="unknown keys"):
        load_config(bad_path)
    bad_path.write_text(json.dumps({"login_paths": "/x"}), encoding="utf-8")
    with pytest.raises(ValueError, match="list of strings"):
        load_config(bad_path)
    bad_path.write_text("{broken", encoding="utf-8")
    with pytest.raises(ValueError, match="not valid JSON"):
        load_config(bad_path)
    bad_path.write_text(json.dumps({"login_paths": [""]}), encoding="utf-8")
    with pytest.raises(ValueError, match="must not be empty"):
        load_config(bad_path)
    bad_path.write_text(json.dumps({"session_cookie_names": [" "]}), encoding="utf-8")
    with pytest.raises(ValueError, match="must not be empty"):
        load_config(bad_path)


def test_cli_session_cookie_flag_promotes_custom_name(tmp_path, capsys):
    har = {
        "log": {
            "version": "1.2",
            "creator": {"name": "fixture", "version": "1"},
            "entries": [
                {
                    "startedDateTime": "2026-01-01T09:00:00.000Z",
                    "request": {
                        "method": "GET",
                        "url": "https://app.example.test/login",
                        "headers": [],
                        "cookies": [],
                        "queryString": [],
                    },
                    "response": {
                        "status": 200,
                        "statusText": "OK",
                        "headers": [
                            {
                                "name": "Set-Cookie",
                                "value": "customsess=SECRET-custom-1; Path=/; Secure; HttpOnly",
                            }
                        ],
                        "cookies": [],
                        "content": {"mimeType": "text/html", "text": "login"},
                        "redirectURL": "",
                    },
                },
                {
                    "startedDateTime": "2026-01-01T09:00:05.000Z",
                    "request": {
                        "method": "POST",
                        "url": "https://app.example.test/login",
                        "headers": [{"name": "Cookie", "value": "customsess=SECRET-custom-1"}],
                        "cookies": [{"name": "customsess", "value": "SECRET-custom-1"}],
                        "queryString": [],
                        "postData": {
                            "mimeType": "application/x-www-form-urlencoded",
                            "params": [{"name": "password", "value": "SECRET-pw"}],
                        },
                    },
                    "response": {
                        "status": 302,
                        "statusText": "Found",
                        "headers": [{"name": "Location", "value": "/home"}],
                        "cookies": [],
                        "content": {"mimeType": "text/html", "text": ""},
                        "redirectURL": "https://app.example.test/home",
                    },
                },
                {
                    "startedDateTime": "2026-01-01T09:00:06.000Z",
                    "request": {
                        "method": "GET",
                        "url": "https://app.example.test/home",
                        "headers": [{"name": "Cookie", "value": "customsess=SECRET-custom-1"}],
                        "cookies": [{"name": "customsess", "value": "SECRET-custom-1"}],
                        "queryString": [],
                    },
                    "response": {
                        "status": 200,
                        "statusText": "OK",
                        "headers": [],
                        "cookies": [],
                        "content": {"mimeType": "text/html", "text": "home"},
                        "redirectURL": "",
                    },
                },
            ],
        }
    }
    path = tmp_path / "custom.har"
    path.write_text(json.dumps(har), encoding="utf-8")

    # customsess is sent on the authenticated /home request, so behavioural
    # tracking flags it even without the flag; the flag tracks it by name
    # (covered in test_session_cookie_flag_matters_without_after_presentation).
    assert main([str(path), "--session-cookie", "customsess", "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert "AUTH_SESSION_NOT_ROTATED" in [f["code"] for f in payload["findings"]]


def test_markdown_output_has_findings_and_no_values(capsys):
    assert main([str(FIXTURES / "example.har"), "--markdown"]) == 1
    out = capsys.readouterr().out
    assert "# loginlens auth-flow report" in out
    assert "AUTH_SESSION_NOT_ROTATED" in out
    assert "SESSION_REUSED_AFTER_LOGOUT" in out
    assert "SECRET-example" not in out


def test_cookies_array_rotation_seen_when_header_carries_other_cookie():
    # The auth response sets only an unrelated header cookie; the new
    # session value exists solely in response.cookies. The capture ends
    # at the login response, so rotation is only observable via the array.
    entries = [
        har_entry(
            "GET",
            "https://app.example.test/login",
            resp_headers=set_cookie_header(
                "session=SECRET-array-old; Path=/; Secure; HttpOnly\ntheme=dark; Path=/"
            ),
        ),
        login_post(
            req_headers=cookie_header("session=SECRET-array-old"),
            resp_headers=[
                *set_cookie_header("theme=dark; Path=/"),
                {"name": "Location", "value": "/dashboard"},
            ],
            resp_cookies=[
                {
                    "name": "session",
                    "value": "SECRET-array-new",
                    "path": "/",
                    "domain": "app.example.test",
                    "expires": "2030-01-01T00:00:00.000Z",
                    "httpOnly": True,
                    "secure": True,
                    "sameSite": "Lax",
                }
            ],
            status=302,
        ),
    ]
    report = report_from(entries)
    assert report["summary"]["rotations_observed"] == 1
    assert "AUTH_SESSION_NOT_ROTATED" not in codes(report)
    assert report["summary"]["tracked_session_cookies"] == ["session"]


def test_unrelated_cookies_across_login_are_not_flagged():
    entries = [
        har_entry(
            "GET",
            "https://app.example.test/login",
            resp_headers=[
                *set_cookie_header("session=SECRET-rot-old; Path=/; Secure; HttpOnly"),
                *set_cookie_header("csrftoken=SECRET-csrf-1; Path=/"),
                *set_cookie_header("_ga=SECRET-ga-1; Path=/"),
            ],
        ),
        login_post(
            req_headers=cookie_header(
                "session=SECRET-rot-old; csrftoken=SECRET-csrf-1; _ga=SECRET-ga-1"
            ),
            resp_headers=[
                *set_cookie_header("session=SECRET-rot-new; Path=/; Secure; HttpOnly"),
                *set_cookie_header("csrftoken=SECRET-csrf-1; Path=/"),
                *set_cookie_header("_ga=SECRET-ga-1; Path=/"),
                {"name": "Location", "value": "/dashboard"},
            ],
            status=302,
        ),
        har_entry(
            "GET",
            "https://app.example.test/dashboard",
            req_headers=cookie_header(
                "session=SECRET-rot-new; csrftoken=SECRET-csrf-1; _ga=SECRET-ga-1"
            ),
            body="dashboard",
        ),
    ]
    report = report_from(entries)
    assert codes(report) == []
    assert report["summary"]["tracked_session_cookies"] == ["session"]


def test_opaque_cookie_tracked_by_behaviour_across_login():
    # app_id is not session-like by name and the auth response never sets
    # it, but it is presented before login and on the authenticated
    # dashboard afterwards: the in-place upgrade is fixation.
    entries = [
        har_entry(
            "GET",
            "https://app.example.test/login",
            resp_headers=set_cookie_header("app_id=SECRET-opaque-1; Path=/; Secure; HttpOnly"),
        ),
        login_post(
            req_headers=cookie_header("app_id=SECRET-opaque-1"),
            resp_headers=[{"name": "Location", "value": "/dashboard"}],
            status=302,
        ),
        har_entry(
            "GET",
            "https://app.example.test/dashboard",
            req_headers=cookie_header("app_id=SECRET-opaque-1"),
            body="dashboard",
        ),
    ]
    report = report_from(entries)
    assert "AUTH_SESSION_NOT_ROTATED" in codes(report)
    assert "app_id" in report["summary"]["tracked_session_cookies"]


def test_opaque_cookie_set_by_auth_but_never_sent_after_is_not_tracked():
    entries = [
        har_entry(
            "GET",
            "https://app.example.test/login",
            resp_headers=set_cookie_header("app_id=SECRET-opaque-2; Path=/; Secure; HttpOnly"),
        ),
        login_post(
            req_headers=cookie_header("app_id=SECRET-opaque-2"),
            resp_headers=[
                *set_cookie_header("app_id=SECRET-opaque-2; Path=/; Secure; HttpOnly"),
                {"name": "Location", "value": "/dashboard"},
            ],
            status=302,
        ),
    ]
    report = report_from(entries)
    assert "AUTH_SESSION_NOT_ROTATED" not in codes(report)
    assert "app_id" not in report["summary"]["tracked_session_cookies"]
    # Naming it explicitly makes the same-value reissue at login a finding.
    named = report_from(entries, ClassifierConfig(session_cookie_names={"app_id"}))
    assert "AUTH_SESSION_NOT_ROTATED" in codes(named)


def _logout_flow(final_entries):
    return [
        har_entry(
            "GET",
            "https://app.example.test/login",
            resp_headers=set_cookie_header("session=SECRET-lo-old; Path=/; Secure; HttpOnly"),
        ),
        login_post(
            req_headers=cookie_header("session=SECRET-lo-old"),
            resp_headers=[
                *set_cookie_header("session=SECRET-lo-new; Path=/; Secure; HttpOnly"),
                {"name": "Location", "value": "/dashboard"},
            ],
            status=302,
        ),
        har_entry(
            "GET",
            "https://app.example.test/dashboard",
            req_headers=cookie_header("session=SECRET-lo-new"),
            body="dashboard",
        ),
        har_entry(
            "POST",
            "https://app.example.test/logout",
            req_headers=cookie_header("session=SECRET-lo-new"),
            resp_headers=[
                {"name": "Location", "value": "/login"},
                *set_cookie_header("session=; Path=/; Max-Age=0; Secure; HttpOnly"),
            ],
            status=302,
        ),
        *final_entries,
    ]


def test_reuse_after_logout_needs_a_successful_non_login_response():
    rejected = _logout_flow(
        [
            har_entry(
                "GET",
                "https://app.example.test/dashboard",
                req_headers=cookie_header("session=SECRET-lo-new"),
                resp_headers=[{"name": "Location", "value": "/login"}],
                status=302,
            ),
            har_entry(
                "GET",
                "https://app.example.test/login",
                req_headers=cookie_header("session=SECRET-lo-new"),
                body='<form><input type="password" name="password"></form>',
            ),
        ]
    )
    report = report_from(rejected)
    assert codes(report) == []

    accepted = _logout_flow(
        [
            har_entry(
                "GET",
                "https://app.example.test/dashboard",
                req_headers=cookie_header("session=SECRET-lo-new"),
                body="dashboard",
            )
        ]
    )
    accepted_report = report_from(accepted)
    assert codes(accepted_report) == ["SESSION_REUSED_AFTER_LOGOUT"]


def _spa_report(body, config=None):
    entries = [
        har_entry(
            "POST",
            "https://api.example.test/api/auth/login",
            body=body,
            post={"mimeType": "application/json", "text": '{"password": "SECRET-spa-pw"}'},
        )
    ]
    return report_from(entries, config)


def test_spa_success_detection():
    # An explicit false status key is failure evidence, not "unknown".
    assert _spa_report('{"ok": false}')["timeline"][0]["outcome"] == "failure"
    assert _spa_report('{"ok": true}')["timeline"][0]["display_event"] == "login_success"
    assert _spa_report('{"authenticated": true}')["timeline"][0]["outcome"] == "success"
    # A null token is not a token.
    assert _spa_report('{"token": null}')["timeline"][0]["outcome"] == "unknown"
    # Nested token-shaped keys count.
    nested = _spa_report('{"data": {"access_token": "SECRET-nested-token"}}')
    assert nested["timeline"][0]["outcome"] == "success"
    hyphenated = _spa_report('{"data": {"access-token": "SECRET-hyphen-token"}}')
    assert hyphenated["timeline"][0]["outcome"] == "success"
    # User-configured key, plain and dotted.
    configured = ClassifierConfig(success_json_keys={"auth_state"})
    assert _spa_report('{"auth_state": "done"}', configured)["timeline"][0]["outcome"] == "success"
    failed = _spa_report('{"auth_state": "failed"}', configured)
    assert failed["timeline"][0]["outcome"] == "unknown"
    dotted = ClassifierConfig(success_json_keys={"user.id"})
    assert _spa_report('{"user": {"id": 42}}', dotted)["timeline"][0]["outcome"] == "success"
    assert _spa_report('{"user": {"id": 0}}', dotted)["timeline"][0]["outcome"] == "unknown"
    # User-configured status, and bare 200 without it stays unknown.
    assert _spa_report("{}")["timeline"][0]["outcome"] == "unknown"
    by_status = ClassifierConfig(success_statuses={200})
    assert _spa_report("{}", by_status)["timeline"][0]["outcome"] == "success"


def test_spa_success_cli_flags(tmp_path, capsys):
    har = {
        "log": {
            "version": "1.2",
            "creator": {"name": "fixture", "version": "1"},
            "entries": [
                {
                    "request": {
                        "method": "POST",
                        "url": "https://api.example.test/api/auth/login",
                        "headers": [],
                        "cookies": [],
                        "queryString": [],
                        "postData": {
                            "mimeType": "application/json",
                            "text": '{"password": "SECRET-spa-pw"}',
                        },
                    },
                    "response": {
                        "status": 200,
                        "headers": [],
                        "cookies": [],
                        "content": {"mimeType": "application/json", "text": '{"state": "in"}'},
                        "redirectURL": "",
                    },
                }
            ],
        }
    }
    path = tmp_path / "spa.har"
    path.write_text(json.dumps(har), encoding="utf-8")
    assert main([str(path), "--success-json-key", "state", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["files"][0]["timeline"][0]["display_event"] == "login_success"
    with pytest.raises(SystemExit) as excinfo:
        main([str(path), "--success-status", "401"])
    assert excinfo.value.code == 2
    with pytest.raises(SystemExit) as excinfo:
        main([str(path), "--success-json-key", "..bad", "--json"])
    assert excinfo.value.code == 2
    capsys.readouterr()


def test_no_secret_in_redirect_displays_or_malformed_locations(tmp_path, capsys):
    entries = [
        har_entry(
            "GET",
            "https://app.example.test/login",
            resp_headers=set_cookie_header("session=SECRET-rd-old; Path=/; Secure; HttpOnly"),
        ),
        login_post(
            req_headers=cookie_header("session=SECRET-rd-old"),
            resp_headers=[
                *set_cookie_header("session=SECRET-rd-new; Path=/; Secure; HttpOnly"),
                {
                    "name": "Location",
                    "value": "https://evil.example.test/phish?token=SECRET-redirect-token&next=x",
                },
            ],
            status=302,
        ),
        har_entry(
            "GET",
            "https://app.example.test/weird",
            req_headers=cookie_header("session=SECRET-rd-new"),
            resp_headers=[{"name": "Location", "value": "/go?session=SECRET-relative-token"}],
            status=302,
        ),
        har_entry(
            "GET",
            "https://app.example.test/bad",
            req_headers=cookie_header("session=SECRET-rd-new"),
            resp_headers=[{"name": "Location", "value": "http://[bad?token=SECRET-malformed-token"}],
            status=302,
        ),
    ]
    path = tmp_path / "redirects.har"
    document = {
        "log": {"version": "1.2", "creator": {"name": "f", "version": "1"}, "entries": entries}
    }
    path.write_text(json.dumps(document), encoding="utf-8")
    for extra in ([], ["--json"], ["--markdown"]):
        capsys.readouterr()
        main([str(path), *extra])
        blob = capsys.readouterr().out
        for secret in (
            "SECRET-redirect-token",
            "SECRET-relative-token",
            "SECRET-malformed-token",
            "SECRET-rd-old",
            "SECRET-rd-new",
        ):
            assert secret not in blob, f"{secret} leaked with {extra}"


def test_cookie_hygiene_aggregated_per_cookie_name():
    entries = [
        har_entry(
            "GET",
            "https://app.example.test/login",
            resp_headers=set_cookie_header("session=SECRET-hyg-1; Path=/; Secure"),
        ),
        login_post(
            req_headers=cookie_header("session=SECRET-hyg-1"),
            resp_headers=[
                *set_cookie_header("session=SECRET-hyg-2; Path=/; Secure"),
                {"name": "Location", "value": "/dashboard"},
            ],
            status=302,
        ),
        har_entry(
            "GET",
            "https://app.example.test/dashboard",
            req_headers=cookie_header("session=SECRET-hyg-2"),
            resp_headers=set_cookie_header("session=SECRET-hyg-2; Path=/; Secure"),
            body="dashboard",
        ),
    ]
    report = report_from(entries)
    assert codes(report).count("SESSION_COOKIE_WITHOUT_HTTPONLY") == 1


def test_deep_and_weird_input_does_not_crash(tmp_path, capsys):
    deep_body = '{"a":' * 4000 + "1" + "}" * 4000
    report = _spa_report(deep_body)
    assert report["timeline"][0]["outcome"] == "unknown"

    deep_file = tmp_path / "deep.har"
    deep_text = '{"log": {"entries": [' + '{"a":' * 4000 + "1" + "}" * 4000 + "]}}"
    deep_file.write_text(deep_text, encoding="utf-8")
    assert main([str(deep_file)]) == 2
    capsys.readouterr()

    weird = tmp_path / "weird.har"
    weird.write_text(
        json.dumps(
            {
                "log": {
                    "version": "1.2",
                    "creator": {"name": "f", "version": "1"},
                    "entries": [
                        {
                            "request": {
                                "method": "GET",
                                "url": "https://app.example.test/login",
                                "headers": {"Cookie": "session=SECRET-weird-1"},
                                "cookies": [{"name": 7, "value": None}],
                                "queryString": [],
                            },
                            "response": {
                                "status": "200",
                                "headers": {
                                    "Set-Cookie": "session=SECRET-weird-1; Path=/; Secure; HttpOnly"
                                },
                                "cookies": [],
                                "content": {"text": "login"},
                                "redirectURL": "",
                            },
                        }
                    ],
                }
            }
        ),
        encoding="utf-8",
    )
    payload_report = analyze_file(weird, ClassifierConfig())
    assert payload_report["summary"]["entries_parsed"] == 1
    session_set = payload_report["timeline"][0]["session_set"]
    assert [item["name"] for item in session_set] == ["session"]


def test_nasty_entry_types_unicode_crlf_and_huge_values(tmp_path):
    garbage = report_from([None, 42, "junk", [], {"request": None, "response": {}}])
    assert garbage["summary"]["entries_parsed"] == 0
    assert garbage["summary"]["entries_malformed"] == 5
    assert codes(garbage) == ["MALFORMED_HAR_ENTRIES"]

    document = {
        "log": {
            "version": "1.2",
            "creator": {"name": "f", "version": "1"},
            "entries": [
                har_entry(
                    "GET",
                    "https://app.example.test/café/login",
                    resp_headers=set_cookie_header(
                        "session=" + "x" * 200_000 + "; Path=/; Secure; HttpOnly"
                    ),
                    body="y" * 200_000,
                )
            ],
        }
    }
    path = tmp_path / "crlf.har"
    path.write_bytes(json.dumps(document).replace("\n", "\r\n").encode("utf-8"))
    report = analyze_file(path, ClassifierConfig())
    assert report["summary"]["entries_parsed"] == 1
    assert report["timeline"][0]["event"] == "login_page"
    assert "x" * 100 not in json.dumps(report)


def test_config_success_options_validation(tmp_path):
    config_path = tmp_path / "spa.json"
    config_path.write_text(
        json.dumps({"success_json_keys": ["user.id"], "success_statuses": [201]}),
        encoding="utf-8",
    )
    config = load_config(config_path)
    assert config.success_json_keys == {"user.id"}
    assert config.success_statuses == {201}

    config_path.write_text(json.dumps({"success_statuses": [401]}), encoding="utf-8")
    with pytest.raises(ValueError, match="below 400"):
        load_config(config_path)
    config_path.write_text(json.dumps({"success_json_keys": ["..bad"]}), encoding="utf-8")
    with pytest.raises(ValueError, match="dotted paths"):
        load_config(config_path)


def test_failed_sso_callback_is_not_an_auth_boundary():
    entries = [
        har_entry(
            "GET",
            "https://app.example.test/login",
            resp_headers=set_cookie_header("session=SECRET-sso-old; Path=/; Secure; HttpOnly"),
        ),
        har_entry(
            "GET",
            "https://app.example.test/oauth/callback?code=x",
            status=401,
            req_headers=cookie_header("session=SECRET-sso-old"),
            body="denied",
        ),
        har_entry(
            "GET",
            "https://app.example.test/dashboard",
            req_headers=cookie_header("session=SECRET-sso-old"),
            body="dash",
        ),
    ]
    report = report_from(entries)
    assert report["timeline"][1]["outcome"] == "failure"
    assert codes(report) == []


def test_protocol_relative_same_host_redirect_after_login_is_not_external():
    entries = [
        har_entry(
            "GET",
            "https://app.example.test/login",
            resp_headers=set_cookie_header("session=SECRET-pr-old; Path=/; Secure; HttpOnly"),
        ),
        login_post(
            req_headers=cookie_header("session=SECRET-pr-old"),
            status=302,
            resp_headers=[
                *set_cookie_header("session=SECRET-pr-new; Path=/; Secure; HttpOnly"),
                {"name": "Location", "value": "//app.example.test/dashboard"},
            ],
        ),
        har_entry(
            "GET",
            "https://app.example.test/dashboard",
            req_headers=cookie_header("session=SECRET-pr-new"),
            body="dash",
        ),
    ]
    report = report_from(entries)
    assert codes(report) == []
    assert report["timeline"][1]["redirect"]["kind"] == "protocol-relative"


def test_cross_host_cookie_presentation_does_not_decide_rotation():
    entries = [
        har_entry(
            "GET",
            "https://app.example.test/login",
            resp_headers=set_cookie_header("session=SECRET-xh-old; Path=/; Secure; HttpOnly"),
        ),
        login_post(
            req_headers=cookie_header("session=SECRET-xh-old"),
            status=302,
            resp_headers=[{"name": "Location", "value": "/dashboard"}],
        ),
        har_entry(
            "GET",
            "https://tracker.example.net/pixel",
            req_headers=cookie_header("session=SECRET-xh-old"),
            body="x",
        ),
        har_entry(
            "GET",
            "https://app.example.test/dashboard",
            req_headers=cookie_header("session=SECRET-xh-new"),
            body="dash",
        ),
    ]
    report = report_from(entries)
    assert report["summary"]["rotations_observed"] == 1
    assert report["summary"]["rotations_not_rotated"] == 0
    assert codes(report) == []


def test_authorization_scheme_case_and_spacing_do_not_count_as_rotation():
    def auth(value):
        return [{"name": "Authorization", "value": value}]

    entries = [
        har_entry("GET", "https://api.example.test/me", req_headers=auth("Bearer TOK"), body="{}"),
        har_entry(
            "POST",
            "https://api.example.test/api/auth/login",
            status=200,
            req_headers=auth("bearer TOK"),
            body='{"token": "TOK"}',
            post={"mimeType": "application/json", "text": '{"password": "pw"}'},
        ),
        har_entry(
            "GET", "https://api.example.test/me", req_headers=auth("BEARER  TOK"), body="{}"
        ),
    ]
    report = report_from(entries)
    assert codes(report) == ["AUTH_SESSION_NOT_ROTATED"]


def test_login_bounce_to_login_page_setting_cookie_is_not_success():
    entries = [
        har_entry(
            "GET",
            "https://app.example.test/login",
            resp_headers=set_cookie_header("session=SECRET-bounce-1; Path=/; Secure; HttpOnly"),
        ),
        login_post(
            req_headers=cookie_header("session=SECRET-bounce-1"),
            status=302,
            resp_headers=[
                *set_cookie_header("session=SECRET-bounce-2; Path=/; Secure; HttpOnly"),
                {"name": "Location", "value": "/login"},
            ],
        ),
    ]
    report = report_from(entries)
    assert report["timeline"][1]["outcome"] == "unknown"
    assert codes(report) == []


def test_query_hygiene_requires_a_value_and_http_tokens_are_high():
    empty = report_from(
        [har_entry("GET", "https://app.example.test/login?password=&token=", body="login")]
    )
    assert codes(empty) == []

    over_http = report_from(
        [har_entry("GET", "http://app.example.test/x?access_token=abc", body="x")]
    )
    severities = {f["code"]: f["severity"] for f in over_http["findings"]}
    assert severities["AUTH_MATERIAL_IN_QUERY_STRING"] == "high"

    overlap = report_from(
        [har_entry("GET", "https://app.example.test/x?token=abc", body="x")],
        ClassifierConfig(password_param_names={"token"}),
    )
    assert codes(overlap) == ["PASSWORD_IN_QUERY_STRING"]


def test_https_session_cookie_without_secure_is_flagged():
    entries = [
        har_entry(
            "GET",
            "https://app.example.test/login",
            resp_headers=set_cookie_header("session=SECRET-nosec-1; Path=/; HttpOnly"),
        ),
        login_post(
            req_headers=cookie_header("session=SECRET-nosec-1"),
            status=302,
            resp_headers=[
                *set_cookie_header("session=SECRET-nosec-2; Path=/; HttpOnly"),
                {"name": "Location", "value": "/dashboard"},
            ],
        ),
    ]
    report = report_from(entries)
    assert codes(report) == ["SESSION_COOKIE_WITHOUT_SECURE"]
    assert report["findings"][0]["severity"] == "medium"


def test_reuse_after_logout_stops_at_next_login():
    entries = [
        har_entry(
            "GET",
            "https://app.example.test/login",
            resp_headers=set_cookie_header("session=SECRET-cycle-1; Path=/; Secure; HttpOnly"),
        ),
        login_post(
            req_headers=cookie_header("session=SECRET-cycle-1"),
            status=302,
            resp_headers=[
                *set_cookie_header("session=SECRET-cycle-2; Path=/; Secure; HttpOnly"),
                {"name": "Location", "value": "/dashboard"},
            ],
        ),
        har_entry(
            "POST",
            "https://app.example.test/logout",
            req_headers=cookie_header("session=SECRET-cycle-2"),
            status=302,
            resp_headers=[
                {"name": "Location", "value": "/login"},
                *set_cookie_header("session=; Path=/; Max-Age=0; Secure; HttpOnly"),
            ],
        ),
        har_entry(
            "GET",
            "https://app.example.test/login",
            resp_headers=set_cookie_header("session=SECRET-cycle-2; Path=/; Secure; HttpOnly"),
        ),
        login_post(
            req_headers=cookie_header("session=SECRET-cycle-2"),
            status=302,
            resp_headers=[{"name": "Location", "value": "/dashboard"}],
        ),
        har_entry(
            "GET",
            "https://app.example.test/dashboard",
            req_headers=cookie_header("session=SECRET-cycle-2"),
            body="dash",
        ),
    ]
    report = report_from(entries)
    # The second login not rotating is flagged; the old value being
    # presented after that login is not also counted as logout reuse.
    assert codes(report) == ["AUTH_SESSION_NOT_ROTATED"]


def test_login_content_detection_anchors_on_password_input_type():
    hint = _logout_flow(
        [
            har_entry(
                "GET",
                "https://app.example.test/dashboard",
                req_headers=cookie_header("session=SECRET-lo-new"),
                body='hint: type="password" <input type="text" name="password_hint">',
            )
        ]
    )
    assert codes(report_from(hint)) == ["SESSION_REUSED_AFTER_LOGOUT"]

    soft_login = _logout_flow(
        [
            har_entry(
                "GET",
                "https://app.example.test/account",
                req_headers=cookie_header("session=SECRET-lo-new"),
                body='<form><input type="password" name="password"></form>',
            )
        ]
    )
    assert codes(report_from(soft_login)) == []


def test_rotation_after_search_stops_at_next_auth_success():
    entries = [
        har_entry(
            "GET",
            "https://app.example.test/login",
            resp_headers=set_cookie_header("session=SECRET-bound-1; Path=/; Secure; HttpOnly"),
        ),
        login_post(
            req_headers=cookie_header("session=SECRET-bound-1"),
            status=302,
            resp_headers=[{"name": "Location", "value": "/mfa/verify"}],
        ),
        har_entry(
            "POST",
            "https://app.example.test/mfa/verify",
            status=302,
            resp_headers=[
                *set_cookie_header("session=SECRET-bound-2; Path=/; Secure; HttpOnly"),
                {"name": "Location", "value": "/dashboard"},
            ],
            post={
                "mimeType": "application/x-www-form-urlencoded",
                "params": [{"name": "code", "value": "123456"}],
            },
        ),
        har_entry(
            "GET",
            "https://app.example.test/dashboard",
            req_headers=cookie_header("session=SECRET-bound-2"),
            body="dash",
        ),
    ]
    report = report_from(entries)
    # The MFA rotation must not be credited to the login before it.
    assert report["timeline"][1]["rotation"][0]["result"] == "unverifiable"
    assert report["summary"]["rotations_observed"] == 1
    assert report["summary"]["rotations_unverifiable"] == 1
    assert codes(report) == []


def test_rotation_before_search_stops_at_logout():
    entries = [
        har_entry(
            "GET",
            "https://app.example.test/login",
            resp_headers=set_cookie_header("session=SECRET-pre-1; Path=/; Secure; HttpOnly"),
        ),
        login_post(
            req_headers=cookie_header("session=SECRET-pre-1"),
            status=302,
            resp_headers=[
                *set_cookie_header("session=SECRET-pre-2; Path=/; Secure; HttpOnly"),
                {"name": "Location", "value": "/dashboard"},
            ],
        ),
        har_entry(
            "GET",
            "https://app.example.test/dashboard",
            req_headers=cookie_header("session=SECRET-pre-2"),
            body="dash",
        ),
        har_entry(
            "POST",
            "https://app.example.test/logout",
            req_headers=cookie_header("session=SECRET-pre-2"),
            status=302,
            resp_headers=[
                {"name": "Location", "value": "/login"},
                *set_cookie_header("session=; Path=/; Max-Age=0; Secure; HttpOnly"),
            ],
        ),
        login_post(
            status=302,
            resp_headers=[
                *set_cookie_header("session=SECRET-pre-3; Path=/; Secure; HttpOnly"),
                {"name": "Location", "value": "/dashboard"},
            ],
        ),
        har_entry(
            "GET",
            "https://app.example.test/dashboard",
            req_headers=cookie_header("session=SECRET-pre-3"),
            body="dash",
        ),
    ]
    report = report_from(entries)
    # Only the first login has a before/after pair; the pre-logout session
    # is not the pre-auth session for the second login.
    assert report["summary"]["rotations_observed"] == 1
    assert report["timeline"][4]["rotation"] == []
    assert codes(report) == []


def test_redirect_param_must_match_host_and_path_and_bad_ipv6_is_safe():
    def flow(next_value):
        entries = [
            har_entry(
                "GET",
                "https://app.example.test/login",
                resp_headers=set_cookie_header(
                    "session=SECRET-rp-old; Path=/; Secure; HttpOnly"
                ),
            ),
            login_post(
                url=f"https://app.example.test/login?next={next_value}",
                req_headers=cookie_header("session=SECRET-rp-old"),
                status=302,
                resp_headers=[
                    *set_cookie_header("session=SECRET-rp-new; Path=/; Secure; HttpOnly"),
                    {"name": "Location", "value": "https://evil.example.test/dashboard"},
                ],
            ),
        ]
        return report_from(entries)

    same_path = flow("/dashboard")
    severities = {f["code"]: f["severity"] for f in same_path["findings"]}
    assert severities["POST_AUTH_EXTERNAL_REDIRECT"] == "medium"

    bad_ipv6 = flow("http://[bad")
    severities = {f["code"]: f["severity"] for f in bad_ipv6["findings"]}
    assert severities["POST_AUTH_EXTERNAL_REDIRECT"] == "medium"


def test_surrogate_url_entry_is_malformed_not_a_crash(tmp_path, capsys):
    document = {
        "log": {
            "version": "1.2",
            "creator": {"name": "f", "version": "1"},
            "entries": [
                har_entry("GET", "https://app.example.test/caf\ud800/login", body="x")
            ],
        }
    }
    path = tmp_path / "surrogate.har"
    path.write_text(json.dumps(document), encoding="utf-8")
    report = analyze_file(path, ClassifierConfig())
    assert report["summary"]["entries_parsed"] == 0
    assert codes(report) == ["MALFORMED_HAR_ENTRIES"]
    assert main([str(path)]) == 1
    capsys.readouterr()


def test_control_characters_do_not_reach_any_report_output(tmp_path, capsys):
    esc = "\x1b[31mINJECTED\x1b[0m"
    document = {
        "log": {
            "version": "1.2",
            "creator": {"name": "f", "version": "1"},
            "entries": [
                {
                    "startedDateTime": "2026-01-01T10:00:00.000Z",
                    "request": {
                        "method": "GET",
                        "url": f"https://app.example.test/login{esc}/x?password=SECRET-ctrl-1",
                        "headers": [],
                        "cookies": [],
                        "queryString": [{"name": f"{esc}\nFAKE-LINE", "value": "v"}],
                    },
                    "response": {
                        "status": 200,
                        "headers": [
                            {
                                "name": "Set-Cookie",
                                "value": "session=SECRET-ctrl-2; Path=/; Secure; HttpOnly",
                            }
                        ],
                        "cookies": [],
                        "content": {"text": "login"},
                    },
                }
            ],
        }
    }
    path = tmp_path / "control.har"
    path.write_text(json.dumps(document), encoding="utf-8")
    report = analyze_file(path, ClassifierConfig())
    dumped = json.dumps(report)
    assert "\x1b" not in dumped and "\\u001b" not in dumped
    assert "SECRET-ctrl" not in dumped
    assert "\n" not in report["timeline"][0]["path"]
    assert main([str(path)]) == 1
    captured = capsys.readouterr()
    assert "\x1b" not in captured.out
    assert "\nFAKE-LINE" not in captured.out


def test_cookie_name_with_control_characters_is_malformed():
    entries = [
        har_entry(
            "POST",
            "https://app.example.test/login",
            req_cookies=[{"name": "session\x1b[31mINJECTED", "value": "SECRET-ctrl-name"}],
            resp_headers=set_cookie_header("session=SECRET-ctrl-name; Path=/"),
        )
    ]
    report = report_from(entries)
    assert report["summary"]["entries_parsed"] == 0
    assert codes(report) == ["MALFORMED_HAR_ENTRIES"]
    assert "SECRET-ctrl-name" not in json.dumps(report)


def test_redirect_location_control_characters_are_sanitized():
    esc = "\x1b[31mINJECTED\x1b[0m"
    entries = [
        login_post(
            "https://app.example.test/login",
            req_headers=cookie_header("session=SECRET-ctrl-loc"),
            resp_headers=[{"name": "Location", "value": f"https://evil.example.test/{esc}"}],
        )
    ]
    report = report_from(entries)
    dumped = json.dumps(report)
    assert "\x1b" not in dumped and "\\u001b" not in dumped
    assert codes(report) == ["POST_AUTH_EXTERNAL_REDIRECT"]


def test_oauth_authorize_is_not_an_auth_success():
    entries = [
        har_entry(
            "GET",
            "https://app.example.test/oauth/authorize?client_id=x",
            status=302,
            resp_headers=[
                {"name": "Location", "value": "https://idp.example.test/login"},
                *set_cookie_header("session=SECRET-authz-1; Path=/; Secure; HttpOnly"),
            ],
        ),
        har_entry(
            "GET",
            "https://idp.example.test/login",
            req_headers=cookie_header("session=SECRET-authz-1"),
            body="idp login",
        ),
    ]
    report = report_from(entries)
    assert report["timeline"][0]["display_event"] == "authorize_request"
    assert report["timeline"][0]["outcome"] is None
    assert codes(report) == []


def test_payment_callback_is_not_an_sso_boundary():
    entries = [
        har_entry(
            "GET",
            "https://app.example.test/login",
            resp_headers=set_cookie_header("session=SECRET-pay-1; Path=/; Secure; HttpOnly"),
        ),
        har_entry(
            "POST",
            "https://app.example.test/payment/callback",
            status=302,
            req_headers=cookie_header("session=SECRET-pay-1"),
            resp_headers=[{"name": "Location", "value": "https://evil.example.test/x"}],
            post={"mimeType": "application/json", "text": "{}"},
        ),
        har_entry(
            "GET",
            "https://app.example.test/dashboard",
            req_headers=cookie_header("session=SECRET-pay-1"),
            body="dash",
        ),
    ]
    report = report_from(entries)
    assert report["timeline"][1]["event"] is None
    assert codes(report) == []


def _bearer_header(value):
    return [{"name": "Authorization", "value": value}]


def test_connect_token_same_bearer_flagged():
    entries = [
        har_entry(
            "GET",
            "https://api.example.test/me",
            req_headers=_bearer_header("Bearer SECRET-ct-old"),
            body="{}",
        ),
        har_entry(
            "POST",
            "https://api.example.test/connect/token",
            status=200,
            req_headers=_bearer_header("Bearer SECRET-ct-old"),
            body='{"access_token": "SECRET-ct-old"}',
            post={
                "mimeType": "application/x-www-form-urlencoded",
                "params": [
                    {"name": "grant_type", "value": "password"},
                    {"name": "password", "value": "pw"},
                ],
            },
        ),
        har_entry(
            "GET",
            "https://api.example.test/me",
            req_headers=_bearer_header("Bearer SECRET-ct-old"),
            body="{}",
        ),
    ]
    report = report_from(entries)
    assert report["timeline"][1]["display_event"] == "token_success"
    assert codes(report) == ["AUTH_SESSION_NOT_ROTATED"]


def test_token_body_same_bearer_flagged_even_when_capture_ends():
    entries = [
        har_entry(
            "GET",
            "https://api.example.test/me",
            req_headers=_bearer_header("Bearer SECRET-tok-old"),
            body="{}",
        ),
        har_entry(
            "POST",
            "https://api.example.test/token",
            status=200,
            req_headers=_bearer_header("Bearer SECRET-tok-old"),
            body='{"access_token": "SECRET-tok-old"}',
            post={
                "mimeType": "application/x-www-form-urlencoded",
                "params": [{"name": "password", "value": "pw"}],
            },
        ),
    ]
    report = report_from(entries)
    assert codes(report) == ["AUTH_SESSION_NOT_ROTATED"]
    assert "SECRET-tok-old" not in json.dumps(report)


def test_token_refresh_grant_is_not_a_login_boundary():
    entries = [
        har_entry(
            "GET",
            "https://api.example.test/me",
            req_headers=_bearer_header("Bearer SECRET-ref-1"),
            body="{}",
        ),
        har_entry(
            "POST",
            "https://api.example.test/connect/token",
            status=200,
            req_headers=_bearer_header("Bearer SECRET-ref-1"),
            body='{"access_token": "SECRET-ref-1"}',
            post={
                "mimeType": "application/x-www-form-urlencoded",
                "params": [
                    {"name": "grant_type", "value": "refresh_token"},
                    {"name": "refresh_token", "value": "SECRET-refresh-1"},
                ],
            },
        ),
        har_entry(
            "GET",
            "https://api.example.test/me",
            req_headers=_bearer_header("Bearer SECRET-ref-1"),
            body="{}",
        ),
    ]
    report = report_from(entries)
    assert report["timeline"][1]["event"] == "token_refresh"
    assert codes(report) == []


def test_saml_acs_same_session_flagged():
    entries = [
        har_entry(
            "GET",
            "https://app.example.test/login",
            resp_headers=set_cookie_header("session=SECRET-saml-1; Path=/; Secure; HttpOnly"),
        ),
        har_entry(
            "POST",
            "https://app.example.test/saml/acs",
            status=302,
            req_headers=cookie_header("session=SECRET-saml-1"),
            resp_headers=[{"name": "Location", "value": "/dashboard"}],
            post={
                "mimeType": "application/x-www-form-urlencoded",
                "params": [{"name": "SAMLResponse", "value": "xyz"}],
            },
        ),
        har_entry(
            "GET",
            "https://app.example.test/dashboard",
            req_headers=cookie_header("session=SECRET-saml-1"),
            body="dash",
        ),
    ]
    report = report_from(entries)
    assert "AUTH_SESSION_NOT_ROTATED" in codes(report)


def test_bare_auth_post_is_a_login_boundary():
    entries = [
        har_entry(
            "GET",
            "https://api.example.test/home",
            resp_headers=set_cookie_header("session=SECRET-bauth-1; Path=/; Secure; HttpOnly"),
        ),
        har_entry(
            "POST",
            "https://api.example.test/api/auth",
            status=302,
            req_headers=cookie_header("session=SECRET-bauth-1"),
            resp_headers=[{"name": "Location", "value": "/dashboard"}],
            post={
                "mimeType": "application/x-www-form-urlencoded",
                "params": [{"name": "password", "value": "pw"}],
            },
        ),
        har_entry(
            "GET",
            "https://api.example.test/dashboard",
            req_headers=cookie_header("session=SECRET-bauth-1"),
            body="dash",
        ),
    ]
    report = report_from(entries)
    assert report["timeline"][1]["display_event"] == "login_success"
    assert "AUTH_SESSION_NOT_ROTATED" in codes(report)


def test_login_then_mfa_presenting_cookie_on_mfa_request_not_flagged_at_login():
    entries = [
        har_entry(
            "GET",
            "https://app.example.test/login",
            resp_headers=set_cookie_header("session=SECRET-lm-1; Path=/; Secure; HttpOnly"),
        ),
        login_post(
            req_headers=cookie_header("session=SECRET-lm-1"),
            status=302,
            resp_headers=[{"name": "Location", "value": "/mfa/verify"}],
        ),
        har_entry(
            "POST",
            "https://app.example.test/mfa/verify",
            status=302,
            req_headers=cookie_header("session=SECRET-lm-1"),
            resp_headers=[
                *set_cookie_header("session=SECRET-lm-2; Path=/; Secure; HttpOnly"),
                {"name": "Location", "value": "/dashboard"},
            ],
            post={
                "mimeType": "application/x-www-form-urlencoded",
                "params": [{"name": "code", "value": "123456"}],
            },
        ),
        har_entry(
            "GET",
            "https://app.example.test/dashboard",
            req_headers=cookie_header("session=SECRET-lm-2"),
            body="dash",
        ),
    ]
    report = report_from(entries)
    assert codes(report) == []
    assert report["summary"]["rotations_observed"] == 1
    assert report["summary"]["rotations_unverifiable"] == 1


def test_interleaved_redirect_chain_still_flagged():
    entries = [
        har_entry(
            "GET",
            "https://app.example.test/login",
            resp_headers=set_cookie_header("session=SECRET-irc-1; Path=/; Secure; HttpOnly"),
        ),
        login_post(
            url="https://app.example.test/login?next=https://evil.example.test/phish",
            req_headers=cookie_header("session=SECRET-irc-1"),
            status=302,
            resp_headers=[
                *set_cookie_header("session=SECRET-irc-2; Path=/; Secure; HttpOnly"),
                {"name": "Location", "value": "/step"},
            ],
        ),
        har_entry("GET", "https://app.example.test/style.css", body="css"),
        har_entry(
            "GET",
            "https://app.example.test/step",
            status=302,
            req_headers=cookie_header("session=SECRET-irc-2"),
            resp_headers=[{"name": "Location", "value": "https://evil.example.test/phish"}],
        ),
        har_entry("GET", "https://evil.example.test/phish", body="phish"),
    ]
    report = report_from(entries)
    severities = {f["code"]: f["severity"] for f in report["findings"]}
    assert severities.get("POST_AUTH_EXTERNAL_REDIRECT") == "high"


def test_benign_preference_and_antiforgery_cookies_across_login_not_flagged():
    entries = [
        har_entry(
            "GET",
            "https://app.example.test/login",
            resp_headers=[
                *set_cookie_header("session=SECRET-pref-1; Path=/; Secure; HttpOnly"),
                *set_cookie_header("ui_lang=en; Path=/"),
                *set_cookie_header("prefs_dark=1; Path=/"),
                *set_cookie_header(
                    ".AspNetCore.Antiforgery.CfDj8abcXYZ123=SECRET-antiforgery-1; Path=/"
                ),
            ],
        ),
        login_post(
            req_headers=cookie_header(
                "session=SECRET-pref-1; ui_lang=en; prefs_dark=1; "
                ".AspNetCore.Antiforgery.CfDj8abcXYZ123=SECRET-antiforgery-1"
            ),
            resp_headers=[
                *set_cookie_header("session=SECRET-pref-2; Path=/; Secure; HttpOnly"),
                {"name": "Location", "value": "/dashboard"},
            ],
            status=302,
        ),
        har_entry(
            "GET",
            "https://app.example.test/dashboard",
            req_headers=cookie_header(
                "session=SECRET-pref-2; ui_lang=en; prefs_dark=1; "
                ".AspNetCore.Antiforgery.CfDj8abcXYZ123=SECRET-antiforgery-1"
            ),
            body="dash",
        ),
    ]
    report = report_from(entries)
    assert codes(report) == []
    assert report["summary"]["tracked_session_cookies"] == ["session"]


def test_failure_bodies_differing_only_by_csrf_value_not_flagged():
    entries = [
        har_entry(
            "POST",
            "https://app.example.test/login",
            status=401,
            body=(
                '<form><input type="hidden" name="csrfmiddlewaretoken" '
                'value="AAA1111111111111"><p>Invalid credentials</p></form>'
            ),
            post={"mimeType": "application/x-www-form-urlencoded", "params": []},
        ),
        har_entry(
            "POST",
            "https://app.example.test/login",
            status=401,
            body=(
                '<form><input type="hidden" name="csrfmiddlewaretoken" '
                'value="BBB2222222222222"><p>Invalid credentials</p></form>'
            ),
            post={"mimeType": "application/x-www-form-urlencoded", "params": []},
        ),
    ]
    assert codes(report_from(entries)) == []


def test_failure_bodies_with_different_messages_still_flagged():
    entries = [
        har_entry(
            "POST",
            "https://app.example.test/login",
            status=401,
            body='{"error": "invalid credentials", "request_id": "r-1111111111"}',
            post={"mimeType": "application/json", "text": '{"password": "pw"}'},
        ),
        har_entry(
            "POST",
            "https://app.example.test/login",
            status=401,
            body='{"error": "no such user", "request_id": "r-2222222222"}',
            post={"mimeType": "application/json", "text": '{"password": "pw"}'},
        ),
    ]
    assert codes(report_from(entries)) == ["LOGIN_FAILURE_MESSAGES_DIFFER"]


def test_localhost_session_without_secure_not_flagged():
    entries = [
        har_entry(
            "GET",
            "http://localhost:3000/login",
            resp_headers=set_cookie_header("session=SECRET-local-1; Path=/; HttpOnly"),
        ),
        login_post(
            url="http://localhost:3000/login",
            req_headers=cookie_header("session=SECRET-local-1"),
            status=302,
            resp_headers=[
                *set_cookie_header("session=SECRET-local-2; Path=/; HttpOnly"),
                {"name": "Location", "value": "/dashboard"},
            ],
        ),
    ]
    assert codes(report_from(entries)) == []


def test_token_like_path_segment_redacted_in_all_formats(tmp_path, capsys):
    secret_segment = "123e4567-e89b-12d3-a456-426614174000"
    har = {
        "log": {
            "version": "1.2",
            "creator": {"name": "f", "version": "1"},
            "entries": [
                har_entry(
                    "GET",
                    f"https://app.example.test/reset/{secret_segment}",
                    body="reset",
                ),
                har_entry(
                    "GET",
                    "https://app.example.test/login",
                    status=302,
                    resp_headers=[
                        {
                            "name": "Location",
                            "value": f"https://evil.example.test/x/{secret_segment}",
                        }
                    ],
                ),
            ],
        }
    }
    path = tmp_path / "pathsecret.har"
    path.write_text(json.dumps(har), encoding="utf-8")
    for extra in ([], ["--json"], ["--markdown"]):
        capsys.readouterr()
        main([str(path), *extra])
        blob = capsys.readouterr().out
        assert secret_segment not in blob, f"path secret leaked with {extra}"


def test_mixed_missing_file_is_exit_2_even_with_findings(capsys):
    assert main([str(FIXTURES / "flawed.har"), str(FIXTURES / "nope.har")]) == 2
    capsys.readouterr()


def test_timestamp_overflow_entry_does_not_crash(tmp_path, capsys):
    entry = har_entry("GET", "https://app.example.test/login", body="login")
    entry["startedDateTime"] = "0001-01-01T00:00:00+14:00"
    har = {
        "log": {
            "version": "1.2",
            "creator": {"name": "f", "version": "1"},
            "entries": [entry],
        }
    }
    path = tmp_path / "overflowts.har"
    path.write_text(json.dumps(har), encoding="utf-8")
    assert main([str(path)]) == 0
    out = capsys.readouterr().out
    assert "login_page" in out


def _mfa_gap_flow(after_login):
    return [
        har_entry(
            "GET",
            "https://app.example.test/login",
            resp_headers=set_cookie_header("session=SECRET-mfa-old; Path=/; Secure; HttpOnly"),
        ),
        login_post(
            req_headers=cookie_header("session=SECRET-mfa-old"),
            status=302,
            resp_headers=[
                *set_cookie_header("session=SECRET-mfa-mid; Path=/; Secure; HttpOnly"),
                {"name": "Location", "value": "/mfa/verify"},
            ],
        ),
        *after_login,
    ]


def _mfa_success_entry():
    return har_entry(
        "POST",
        "https://app.example.test/mfa/verify",
        status=302,
        req_headers=cookie_header("session=SECRET-mfa-mid"),
        resp_headers=[
            *set_cookie_header("session=SECRET-mfa-post; Path=/; Secure; HttpOnly"),
            {"name": "Location", "value": "/dashboard"},
        ],
        post={
            "mimeType": "application/x-www-form-urlencoded",
            "params": [{"name": "code", "value": "123456"}],
        },
    )


def test_mfa_gap_flags_protected_content_before_mfa_success():
    report = report_from(
        _mfa_gap_flow(
            [
                har_entry(
                    "GET",
                    "https://app.example.test/dashboard",
                    req_headers=cookie_header("session=SECRET-mfa-mid"),
                    body="dashboard",
                ),
                _mfa_success_entry(),
                har_entry(
                    "GET",
                    "https://app.example.test/dashboard",
                    req_headers=cookie_header("session=SECRET-mfa-post"),
                    body="dashboard",
                ),
            ]
        )
    )
    assert codes(report).count("AUTH_BEFORE_MFA_COMPLETE") == 1
    finding = next(f for f in report["findings"] if f["code"] == "AUTH_BEFORE_MFA_COMPLETE")
    assert finding["severity"] == "high"
    assert finding["entry_index"] == 1
    assert "entry 2" in " ".join(finding["evidence"])
    blob = json.dumps(report)
    assert "SECRET-mfa-mid" not in blob


def test_mfa_gap_not_flagged_when_mfa_completes_first_or_not_yet_presented():
    completed_first = report_from(
        _mfa_gap_flow(
            [
                _mfa_success_entry(),
                har_entry(
                    "GET",
                    "https://app.example.test/dashboard",
                    req_headers=cookie_header("session=SECRET-mfa-post"),
                    body="dashboard",
                ),
            ]
        )
    )
    assert "AUTH_BEFORE_MFA_COMPLETE" not in codes(completed_first)

    # Dashboard served before any MFA presentation (the healthy fixture
    # shape: redirect to /dashboard, MFA step-up posted later) is not a gap.
    stepup_later = report_from(
        [
            har_entry(
                "GET",
                "https://app.example.test/login",
                resp_headers=set_cookie_header(
                    "session=SECRET-mfa-old; Path=/; Secure; HttpOnly"
                ),
            ),
            login_post(
                req_headers=cookie_header("session=SECRET-mfa-old"),
                status=302,
                resp_headers=[
                    *set_cookie_header("session=SECRET-mfa-mid; Path=/; Secure; HttpOnly"),
                    {"name": "Location", "value": "/dashboard"},
                ],
            ),
            har_entry(
                "GET",
                "https://app.example.test/dashboard",
                req_headers=cookie_header("session=SECRET-mfa-mid"),
                body="dashboard",
            ),
            _mfa_success_entry(),
        ]
    )
    assert "AUTH_BEFORE_MFA_COMPLETE" not in codes(stepup_later)


def test_mfa_gap_ignores_assets_redirects_and_anonymous_requests():
    report = report_from(
        _mfa_gap_flow(
            [
                har_entry(
                    "GET",
                    "https://app.example.test/app.css",
                    req_headers=cookie_header("session=SECRET-mfa-mid"),
                    body="css",
                ),
                har_entry(
                    "GET",
                    "https://app.example.test/dashboard",
                    status=302,
                    req_headers=cookie_header("session=SECRET-mfa-mid"),
                    resp_headers=[{"name": "Location", "value": "/login"}],
                ),
                har_entry(
                    "GET",
                    "https://app.example.test/dashboard",
                    body="dashboard",
                ),
                _mfa_success_entry(),
            ]
        )
    )
    assert "AUTH_BEFORE_MFA_COMPLETE" not in codes(report)


def test_mfa_gap_flags_protected_use_when_capture_ends_before_mfa_success():
    report = report_from(
        _mfa_gap_flow(
            [
                har_entry(
                    "GET",
                    "https://app.example.test/account",
                    req_headers=cookie_header("session=SECRET-mfa-mid"),
                    body="account",
                )
            ]
        )
    )
    assert codes(report).count("AUTH_BEFORE_MFA_COMPLETE") == 1


def _b64url_part(obj):
    raw = json.dumps(obj, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _make_jwt(header, payload):
    signature = base64.urlsafe_b64encode(b"test-signature").decode().rstrip("=")
    return f"{_b64url_part(header)}.{_b64url_part(payload)}.{signature}"


def _jwt_entry(token, *, when="2026-01-01T10:00:00.000Z"):
    entry = har_entry(
        "POST",
        "https://api.example.test/token",
        status=200,
        body=json.dumps({"access_token": token}),
        post={
            "mimeType": "application/x-www-form-urlencoded",
            "params": [{"name": "grant_type", "value": "password"}],
        },
    )
    entry["startedDateTime"] = when
    return entry


def test_jwt_alg_none_and_missing_exp_flagged_without_token_or_claim_values():
    none_token = _make_jwt(
        {"alg": "none", "typ": "JWT"},
        {"sub": "SECRET-jwt-subject-none", "exp": 2000000000, "email": "a@b.example.test"},
    )
    noexp_token = _make_jwt(
        {"alg": "RS256", "typ": "JWT"},
        {"sub": "SECRET-jwt-subject-noexp", "scope": "read"},
    )
    entries = [
        _jwt_entry(none_token),
        har_entry(
            "GET",
            "https://api.example.test/me",
            req_headers=[{"name": "Authorization", "value": f"Bearer {noexp_token}"}],
            body="{}",
        ),
    ]
    entries[1]["startedDateTime"] = "2026-01-01T10:01:00.000Z"
    report = report_from(entries)
    severities = {f["code"]: f["severity"] for f in report["findings"]}
    assert severities.get("JWT_ALG_NONE") == "high"
    assert severities.get("JWT_MISSING_EXP") == "medium"
    blob = json.dumps(report)
    assert none_token not in blob
    assert noexp_token not in blob
    assert "SECRET-jwt-subject" not in blob
    none_finding = next(f for f in report["findings"] if f["code"] == "JWT_ALG_NONE")
    assert "alg=none" in " ".join(none_finding["evidence"])
    assert "sub" in " ".join(none_finding["evidence"])
    assert "exp" in " ".join(none_finding["evidence"])


def test_jwt_expired_relative_to_entry_time_and_unexpired_is_clean():
    expired = _make_jwt({"alg": "RS256"}, {"sub": "user-1", "exp": 1700000000})
    expired_report = report_from([_jwt_entry(expired)])
    assert "JWT_EXPIRED" in codes(expired_report)
    assert "JWT_MISSING_EXP" not in codes(expired_report)

    unexpired = _make_jwt({"alg": "RS256"}, {"sub": "user-1", "exp": 2000000000})
    clean_report = report_from([_jwt_entry(unexpired)])
    assert codes(clean_report) == []


def test_opaque_and_malformed_jwt_shapes_are_ignored():
    entries = [
        har_entry(
            "GET",
            "https://api.example.test/me",
            req_headers=[{"name": "Authorization", "value": "Bearer SECRET-opaque-token"}],
            body="{}",
        ),
        _jwt_entry("aaa.bbb.ccc"),
        _jwt_entry("not-a-jwt"),
    ]
    report = report_from(entries)
    assert not any(code.startswith("JWT_") for code in codes(report))


def test_human_output_starts_with_verdict_and_shows_why_and_next_step(capsys):
    assert main([str(FIXTURES / "flawed.har")]) == 1
    out = capsys.readouterr().out
    assert "need your attention" in out.splitlines()[0]
    assert "Why:" in out
    assert "Next step:" in out


def _empty_sig_jwt(header, payload):
    return f"{_b64url_part(header)}.{_b64url_part(payload)}."


def test_jwt_alg_none_with_empty_signature_flagged_signed_alg_empty_ignored():
    none_token = _empty_sig_jwt(
        {"alg": "none", "typ": "JWT"}, {"sub": "user-1", "exp": 2000000000}
    )
    entries = [
        _jwt_entry(none_token),
        har_entry(
            "GET",
            "https://api.example.test/me",
            req_headers=[{"name": "Authorization", "value": f"Bearer {none_token}"}],
            body="{}",
        ),
    ]
    report = report_from(entries)
    assert "JWT_ALG_NONE" in codes(report)
    assert "JWT_MISSING_EXP" not in codes(report)
    assert none_token not in json.dumps(report)

    upper_token = _empty_sig_jwt({"alg": "NONE"}, {"sub": "user-2", "exp": 2000000000})
    report = report_from([_jwt_entry(upper_token)])
    assert "JWT_ALG_NONE" in codes(report)

    # An empty signature with a signing alg is not alg=none and stays ignored.
    signed_token = _empty_sig_jwt({"alg": "RS256"}, {"sub": "user-3", "exp": 2000000000})
    report = report_from([_jwt_entry(signed_token)])
    assert not any(code.startswith("JWT_") for code in codes(report))


def test_jwt_carried_in_session_cookie_is_inspected():
    token = _make_jwt(
        {"alg": "none", "typ": "JWT"}, {"sub": "SECRET-cookie-subject", "exp": 1700000000}
    )
    login = login_post(
        status=302,
        resp_headers=[
            {"name": "Location", "value": "/dashboard"},
            {
                "name": "Set-Cookie",
                "value": f"session={token}; Path=/; Secure; HttpOnly",
            },
        ],
    )
    login["startedDateTime"] = "2026-01-01T10:00:00.000Z"
    dash = har_entry(
        "GET",
        "https://app.example.test/dashboard",
        req_headers=cookie_header(f"session={token}"),
        body="dash",
    )
    dash["startedDateTime"] = "2026-01-01T10:01:00.000Z"
    report = report_from([login, dash])
    assert "JWT_ALG_NONE" in codes(report)
    assert "JWT_EXPIRED" in codes(report)
    finding = next(f for f in report["findings"] if f["code"] == "JWT_ALG_NONE")
    assert "session cookie" in " ".join(finding["evidence"])
    assert token not in json.dumps(report)
    assert "SECRET-cookie-subject" not in json.dumps(report)


def test_logon_and_endsession_paths_are_auth_boundaries():
    entries = [
        har_entry(
            "GET",
            "https://app.example.test/Account/LogOn",
            resp_headers=set_cookie_header(
                "session=SECRET-logon-1; Path=/; Secure; HttpOnly"
            ),
        ),
        har_entry(
            "POST",
            "https://app.example.test/Account/LogOn",
            status=302,
            req_headers=cookie_header("session=SECRET-logon-1"),
            resp_headers=[{"name": "Location", "value": "/dashboard"}],
            post={
                "mimeType": "application/x-www-form-urlencoded",
                "params": [{"name": "password", "value": "SECRET-pw"}],
            },
        ),
        har_entry(
            "GET",
            "https://app.example.test/dashboard",
            req_headers=cookie_header("session=SECRET-logon-1"),
            body="dash",
        ),
        har_entry(
            "POST",
            "https://app.example.test/connect/endsession",
            status=302,
            req_headers=cookie_header("session=SECRET-logon-1"),
            resp_headers=[{"name": "Location", "value": "/Account/LogOn"}],
        ),
        har_entry(
            "GET",
            "https://app.example.test/dashboard",
            req_headers=cookie_header("session=SECRET-logon-1"),
            body="dash",
        ),
    ]
    report = report_from(entries)
    assert "AUTH_SESSION_NOT_ROTATED" in codes(report)
    assert "SESSION_REUSED_AFTER_LOGOUT" in codes(report)
    events = [item["display_event"] for item in report["timeline"]]
    assert "login_success" in events
    assert "logout" in [item["event"] for item in report["timeline"]]


def test_hyphenated_token_cookie_alone_proves_login_success():
    entries = [
        login_post(
            status=200,
            resp_headers=set_cookie_header(
                "access-token=SECRET-hyphen-1; Path=/; Secure; HttpOnly"
            ),
            body="{}",
        )
    ]
    report = report_from(entries)
    assert report["timeline"][0]["display_event"] == "login_success"
    assert "access-token" in report["summary"]["tracked_session_cookies"]
    assert "theme" not in report["summary"]["tracked_session_cookies"]


def test_blank_location_redirect_url_external_after_login_flagged():
    entries = [
        har_entry(
            "GET",
            "https://app.example.test/login",
            resp_headers=set_cookie_header(
                "session=SECRET-pre-1; Path=/; Secure; HttpOnly"
            ),
        ),
        login_post(
            status=302,
            req_headers=cookie_header("session=SECRET-pre-1"),
            resp_headers=[
                {"name": "Location", "value": ""},
                {
                    "name": "Set-Cookie",
                    "value": "session=SECRET-post-1; Path=/; Secure; HttpOnly",
                },
            ],
        ),
    ]
    entries[1]["response"]["redirectURL"] = "https://evil.example.test/phish"
    report = report_from(entries)
    assert "POST_AUTH_EXTERNAL_REDIRECT" in codes(report)


def test_refresh_grant_from_urlencoded_text_without_mime_type():
    entries = [
        har_entry(
            "GET",
            "https://api.example.test/me",
            req_headers=[{"name": "Authorization", "value": "Bearer SECRET-ref-1"}],
            body="{}",
        ),
        har_entry(
            "POST",
            "https://api.example.test/connect/token",
            status=200,
            req_headers=[{"name": "Authorization", "value": "Bearer SECRET-ref-1"}],
            body='{"access_token": "SECRET-ref-1"}',
            post={"text": "grant_type=refresh_token&refresh_token=SECRET-refresh-1"},
        ),
        har_entry(
            "GET",
            "https://api.example.test/me",
            req_headers=[{"name": "Authorization", "value": "Bearer SECRET-ref-1"}],
            body="{}",
        ),
    ]
    report = report_from(entries)
    assert report["timeline"][1]["event"] == "token_refresh"
    assert codes(report) == []


def test_ordinary_static_paths_and_theme_cookie_stay_unclassified():
    token = _make_jwt({"alg": "none"}, {"sub": "user-1", "exp": 2000000000})
    entries = [
        har_entry(
            "GET",
            "https://app.example.test/static/help.js",
            req_headers=cookie_header(f"theme={token}"),
            resp_headers=set_cookie_header("theme=dark; Path=/"),
            body="var x = 1;",
        ),
        har_entry(
            "GET",
            "https://app.example.test/catalog",
            req_headers=cookie_header("theme=dark"),
            body="catalog",
        ),
    ]
    report = report_from(entries)
    assert codes(report) == []
    assert [item["event"] for item in report["timeline"]] == [None, None]
    assert report["summary"]["tracked_session_cookies"] == []
