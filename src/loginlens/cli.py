"""Command-line interface for loginlens.

Offline only: reads HAR files the tester already captured and rebuilds the
authentication timeline. There is no network mode, no replay, and no
credential testing. Cookie, token, and password values from the capture are
never printed; identifiers appear as SHA-256 fingerprints.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from loginlens import __version__
from loginlens.analyze import SEVERITY_ORDER, analyze_file
from loginlens.classify import ClassifierConfig, load_config, valid_success_json_key
from loginlens.har import HarFormatError
from loginlens.output import format_json, render_human, render_markdown


def _status_code(text: str) -> int:
    try:
        value = int(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"not a status code: {text!r}") from exc
    if not 100 <= value < 400:
        raise argparse.ArgumentTypeError(f"success status must be below 400, got {value}")
    return value


def _success_json_key(text: str) -> str:
    cleaned = text.strip()
    if not valid_success_json_key(cleaned):
        raise argparse.ArgumentTypeError(
            f"success JSON key must be a key or dotted path, got {text!r}"
        )
    return cleaned.lower()


def _exact_path(text: str) -> str:
    cleaned = text.strip()
    if not cleaned:
        raise argparse.ArgumentTypeError("path must not be empty")
    normalized = cleaned.lower().rstrip("/") or "/"
    return normalized if normalized.startswith("/") else "/" + normalized


def _cookie_name(text: str) -> str:
    cleaned = text.strip()
    if not cleaned:
        raise argparse.ArgumentTypeError("cookie name must not be empty")
    return cleaned.lower()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="loginlens",
        description=(
            "Reconstruct an authentication timeline from a HAR capture: login, MFA, logout, "
            "password-reset and redirect events in order, with session-cookie fingerprints "
            "compared across each authentication boundary. Does the session rotate on login? "
            "Is it still presented after logout? Where does the post-login redirect land? "
            "Values are never shown; only fingerprints."
        ),
        epilog=(
            "Event detection anchors on whole path tokens (login, signin, logout, mfa, "
            "password+reset, oauth/connect token endpoints, saml/acs, ...) and on exact-path "
            "overrides. Bare /callback paths are not classified without a protocol or "
            "login/auth token. Outcomes need evidence: a "
            "2xx alone is 'unknown' unless the response sets a fresh session cookie, returns "
            "a token-shaped JSON key, or redirects away from the login page. SPA endpoints "
            "that answer 200 for both outcomes can be taught what success looks like with "
            "--success-json-key / --success-status (or config success_json_keys / "
            "success_statuses). --config JSON keys: login_paths, logout_paths, mfa_paths, "
            "password_reset_paths, refresh_paths, session_cookie_names, redirect_params, "
            "password_param_names, success_json_keys, success_statuses. "
            "Exit codes: 0 = no findings at/above --fail-on, 1 = findings, 2 = usage error."
        ),
    )
    parser.add_argument(
        "hars",
        nargs="+",
        metavar="HAR",
        help="HAR file(s) captured during an authorized test (at least one required)",
    )
    parser.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Emit JSON on stdout instead of the human timeline",
    )
    parser.add_argument(
        "--markdown",
        action="store_true",
        help="Emit a Markdown report (findings with remediation + timeline table)",
    )
    parser.add_argument(
        "--all-entries",
        action="store_true",
        help="Include every HAR entry in the timeline (default: auth-relevant entries only)",
    )
    parser.add_argument(
        "--fail-on",
        choices=["low", "medium", "high", "critical", "never"],
        default="low",
        help="Lowest severity that makes the exit code 1 (default: low)",
    )
    parser.add_argument(
        "--config",
        metavar="FILE",
        help="JSON classifier overrides (exact paths, session cookie and parameter names)",
    )
    parser.add_argument(
        "--login-path",
        action="append",
        type=_exact_path,
        metavar="PATH",
        default=[],
        help="Exact path treated as the login endpoint (repeatable)",
    )
    parser.add_argument(
        "--logout-path",
        action="append",
        type=_exact_path,
        metavar="PATH",
        default=[],
        help="Exact path treated as the logout endpoint (repeatable)",
    )
    parser.add_argument(
        "--mfa-path",
        action="append",
        type=_exact_path,
        metavar="PATH",
        default=[],
        help="Exact path treated as an MFA step (repeatable)",
    )
    parser.add_argument(
        "--password-reset-path",
        action="append",
        type=_exact_path,
        metavar="PATH",
        default=[],
        help="Exact path treated as a password-reset request (repeatable)",
    )
    parser.add_argument(
        "--session-cookie",
        action="append",
        type=_cookie_name,
        metavar="NAME",
        default=[],
        help="Extra cookie name treated as session material (repeatable, case-insensitive)",
    )
    parser.add_argument(
        "--success-json-key",
        action="append",
        type=_success_json_key,
        metavar="KEY",
        default=[],
        help=(
            "JSON key (dotted paths allowed, e.g. user.id) whose truthy value in an "
            "auth response counts as success; for SPA endpoints that return 200 either "
            "way (repeatable)"
        ),
    )
    parser.add_argument(
        "--success-status",
        action="append",
        metavar="CODE",
        type=_status_code,
        default=[],
        help=(
            "Exact response status below 400 that counts as auth success on its own "
            "(repeatable, e.g. 200 or 201)"
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
        help="Show the tool version and exit",
    )
    return parser


def _threshold_findings(reports: list[dict], fail_on: str) -> int:
    if fail_on == "never":
        return 0
    threshold = SEVERITY_ORDER[fail_on]
    return sum(
        1
        for report in reports
        for finding in report["findings"]
        if SEVERITY_ORDER.get(finding["severity"], 0) >= threshold
    )


def main(argv: Sequence[str] | None = None) -> int:
    # A capture can contain unpaired surrogates (from JSON escapes) in
    # values that reach the report; never let printing them crash the run.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, TypeError, ValueError, OSError):
            pass
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.json_output and args.markdown:
        print("error: --json and --markdown cannot be combined", file=sys.stderr)
        return 2

    config = ClassifierConfig()
    if args.config:
        try:
            config = config.merged(load_config(Path(args.config)))
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    cli_extra = ClassifierConfig(
        login_paths={p.strip().lower().rstrip("/") or "/" for p in args.login_path},
        logout_paths={p.strip().lower().rstrip("/") or "/" for p in args.logout_path},
        mfa_paths={p.strip().lower().rstrip("/") or "/" for p in args.mfa_path},
        password_reset_paths={
            p.strip().lower().rstrip("/") or "/" for p in args.password_reset_path
        },
        session_cookie_names={n.strip().lower() for n in args.session_cookie if n.strip()},
        success_json_keys={k.strip().lower() for k in args.success_json_key if k.strip()},
        success_statuses=set(args.success_status),
    )
    config = config.merged(cli_extra)

    reports: list[dict] = []
    ok = True
    for har_text in args.hars:
        path = Path(har_text)
        try:
            report = analyze_file(path, config)
        except HarFormatError as exc:
            print(f"error: {exc}", file=sys.stderr)
            ok = False
            continue
        except Exception as exc:  # never surface a traceback for bad input
            print(f"error: {path}: could not be analyzed ({exc})", file=sys.stderr)
            ok = False
            continue
        if not args.all_entries:
            report = dict(report)
            report["timeline"] = [t for t in report["timeline"] if t["auth_relevant"]]
        reports.append(report)
    if not ok and not reports:
        return 2
    if not ok:
        print(
            "warning: one or more HAR files could not be analyzed (see stderr above)",
            file=sys.stderr,
        )

    if args.json_output:
        payload = {
            "tool": "loginlens",
            "version": __version__,
            "files": reports,
            "findings": [finding for report in reports for finding in report["findings"]],
            "summary": {
                "files": len(reports),
                "findings": sum(len(report["findings"]) for report in reports),
            },
        }
        rendered = format_json(payload)
    elif args.markdown:
        rendered = render_markdown(reports, args.all_entries)
    else:
        rendered = render_human(reports, args.all_entries)
    try:
        print(rendered)
    except BrokenPipeError:
        return 2

    # An input that could not be analyzed is a usage/input error even when
    # another file in the same run produced findings (exit 2, not 1).
    if not ok:
        return 2
    if _threshold_findings(reports, args.fail_on) > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
