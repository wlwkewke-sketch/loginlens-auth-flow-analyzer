"""Human, Markdown, and JSON rendering. Values shown are fingerprints only."""

from __future__ import annotations

import json


def format_json(payload: object) -> str:
    # ASCII-escaped so stray surrogates from a capture cannot break the
    # print or a downstream strict-UTF-8 consumer; JSON parsers decode
    # the escapes back to the same strings.
    return json.dumps(payload, indent=2, ensure_ascii=True, default=str)


def _time_of(iso: str | None) -> str:
    if not iso:
        return "--:--:--"
    # 2026-01-01T10:00:03+00:00 -> 10:00:03
    return iso[11:19] if len(iso) >= 19 else iso


def _session_summary(item: dict) -> str:
    parts: list[str] = []
    for presented in item["session_presented"]:
        if presented["kind"] == "authorization":
            continue  # shown in its own column below
        parts.append(f"{presented['name']}={presented['fingerprint'][:8]}")
    for set_cookie in item["session_set"]:
        parts.append(f"set {set_cookie['name']}={set_cookie['fingerprint'][:8]}")
    for name in item["session_cleared"]:
        parts.append(f"cleared {name}")
    return ",".join(parts)


def _timeline_line(item: dict) -> str:
    bits = [
        f"{item['index']:>3}",
        _time_of(item["time"]),
        item["method"],
        item["path"],
    ]
    if item["status"] is not None:
        bits.append(str(item["status"]))
    event = item["display_event"]
    if event:
        bits.append(f"[{event}]")
    session = _session_summary(item)
    if session:
        bits.append(session)
    if item["authorization_fingerprint"]:
        bits.append(f"auth={item['authorization_fingerprint'][:8]}")
    if item["redirect"]:
        redirect = item["redirect"]
        bits.append(f"-> {redirect['location']} ({redirect['kind']})")
    for rotation in item["rotation"]:
        bits.append(f"rotation:{rotation['result']}")
    if item["query_params"]:
        bits.append(f"query:{','.join(item['query_params'])}")
    return " ".join(bits)


def _summary_lines(summary: dict) -> list[str]:
    events = ", ".join(
        f"{name}={count}" for name, count in sorted(summary["events"].items()) if name != "none"
    )
    lines = [
        f"Entries: {summary['entries_parsed']} parsed, {summary['entries_malformed']} malformed "
        f"(of {summary['entries_total']} total)",
        f"Auth events: {events or 'none detected'}",
        "Rotation on auth: "
        f"{summary['rotations_observed']} observed, {summary['rotations_not_rotated']} not rotated,"
        f" {summary['rotations_unverifiable']} unverifiable (no re-presentation in capture)",
        "Tracked session cookies: " + (", ".join(summary["tracked_session_cookies"]) or "none"),
    ]
    if summary["redirect_kinds"]:
        lines.append(
            "Redirects: "
            + ", ".join(f"{k}={v}" for k, v in sorted(summary["redirect_kinds"].items()))
        )
    return lines


def _verdict_line(reports: list[dict]) -> str:
    counts: dict[str, int] = {}
    total = 0
    for report in reports:
        for finding in report["findings"]:
            counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1
            total += 1
    if total == 0:
        return "No issues need your attention."
    parts = [
        f"{counts[level]} {level}"
        for level in ("critical", "high", "medium", "low")
        if counts.get(level)
    ]
    noun = "thing needs" if total == 1 else "things need"
    return f"{total} {noun} your attention ({', '.join(parts)})."


def render_human(reports: list[dict], all_entries: bool) -> str:
    out: list[str] = [_verdict_line(reports), ""]
    total_findings = 0
    for report in reports:
        out.append(f"=== {report['file']} ===")
        out.extend(_summary_lines(report["summary"]))
        findings = report["findings"]
        total_findings += len(findings)
        out.append("")
        if findings:
            out.append(f"FINDINGS ({len(findings)})")
            for finding in findings:
                where = (
                    f"entry {finding['entry_index']}"
                    if finding["entry_index"] is not None
                    else "file"
                )
                heading = f"[{finding['severity'].upper()}] {finding['code']} ({where})"
                out.append(f"{heading} {finding['title']}")
                out.append(f"  What: {finding['what']}")
                out.append(f"  Why: {finding['why']}")
                for evidence in finding["evidence"]:
                    out.append(f"  Evidence: {evidence}")
                out.append(f"  Next step: {finding['remediation']}")
        else:
            out.append("FINDINGS (0) - none")
        out.append("")
        out.append("TIMELINE (# time method path status [event] session/redirect)")
        shown = (
            report["timeline"]
            if all_entries
            else [t for t in report["timeline"] if t["auth_relevant"]]
        )
        if not shown:
            out.append("  (no auth-relevant entries)")
        for item in shown:
            out.append("  " + _timeline_line(item))
        out.append("")
    out.append(f"Total findings: {total_findings}")
    return "\n".join(out)


def _md_cell(value: object) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def render_markdown(reports: list[dict], all_entries: bool) -> str:
    out: list[str] = ["# loginlens auth-flow report", ""]
    out.append(
        "Reconstructed from HAR traffic. Session and token values are shown as "
        "short SHA-256 fingerprints only; query strings show parameter names, never values."
    )
    out.append("")
    for report in reports:
        out.append(f"## {report['file']}")
        out.append("")
        out.append("| Metric | Value |")
        out.append("|---|---|")
        summary = report["summary"]
        rows = [
            (
                "Entries parsed / malformed",
                f"{summary['entries_parsed']} / {summary['entries_malformed']}",
            ),
            (
                "Auth events",
                ", ".join(
                    f"{name}={count}"
                    for name, count in sorted(summary["events"].items())
                    if name != "none"
                )
                or "none detected",
            ),
            (
                "Rotation observed / not rotated / unverifiable",
                f"{summary['rotations_observed']} / {summary['rotations_not_rotated']} / "
                f"{summary['rotations_unverifiable']}",
            ),
            ("Tracked session cookies", ", ".join(summary["tracked_session_cookies"]) or "none"),
            (
                "Redirect kinds",
                ", ".join(f"{k}={v}" for k, v in sorted(summary["redirect_kinds"].items()))
                or "none",
            ),
        ]
        for key, value in rows:
            out.append(f"| {_md_cell(key)} | {_md_cell(value)} |")
        out.append("")
        findings = report["findings"]
        out.append(f"### Findings ({len(findings)})")
        out.append("")
        if not findings:
            out.append("No findings.")
            out.append("")
        for finding in findings:
            where = (
                f"entry {finding['entry_index']}"
                if finding["entry_index"] is not None
                else "file level"
            )
            out.append(f"#### [{finding['severity'].upper()}] {finding['code']} ({where})")
            out.append(f"- **{finding['title']}**")
            out.append(f"- What: {finding['what']}")
            out.append(f"- Why it matters: {finding['why']}")
            for evidence in finding["evidence"]:
                out.append(f"- Evidence: {evidence}")
            out.append(f"- Remediation: {finding['remediation']}")
            out.append("")
        out.append("### Timeline")
        out.append("")
        out.append("| # | Time | Method | Path | Status | Event | Session material | Redirect |")
        out.append("|---|---|---|---|---|---|---|---|")
        shown = (
            report["timeline"]
            if all_entries
            else [t for t in report["timeline"] if t["auth_relevant"]]
        )
        if not shown:
            out.append("| - | - | - | - | - | (no auth-relevant entries) | - | - |")
        for item in shown:
            redirect = item["redirect"]
            redirect_text = f"{redirect['location']} ({redirect['kind']})" if redirect else "-"
            session = _session_summary(item)
            auth = (
                f"Authorization={item['authorization_fingerprint'][:8]}"
                if item["authorization_fingerprint"]
                else ""
            )
            session_text = ", ".join(part for part in (session, auth) if part) or "-"
            out.append(
                "| "
                + " | ".join(
                    _md_cell(part)
                    for part in (
                        item["index"],
                        _time_of(item["time"]),
                        item["method"],
                        item["path"],
                        item["status"] if item["status"] is not None else "-",
                        item["display_event"] or "-",
                        session_text,
                        redirect_text,
                    )
                )
                + " |"
            )
        out.append("")
    return "\n".join(out)
