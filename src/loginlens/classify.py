"""Auth-event and session-cookie classification.

Matching is anchored: paths are split into segments, segments into tokens,
and a keyword only fires when a whole token equals it. ``/catalog`` never
matches login, and a cookie named ``mysessiondata`` is not a session cookie
by name alone. Exact-path overrides from ``--config`` or the ``--*-path``
flags win over the keyword heuristics.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote

from loginlens import _safe_json as safe_json

_LOGIN_TOKENS = {
    "login",
    "signin",
    "sign_in",
    "log_in",
    "authenticate",
    "logon",
    "authentication",
}
_MFA_TOKENS = {"mfa", "2fa", "otp", "totp", "twofactor", "authenticator"}
_LOGOUT_TOKENS = {"logout", "signout", "endsession"}
_REFRESH_TOKENS = {"refresh"}

# Whole-name (case-insensitive) cookie names that are session cookies in
# frameworks seen in the wild.
_KNOWN_SESSION_NAMES = {
    "session",
    "sessionid",
    "session_id",
    "sid",
    "sess",
    "phpsessid",
    "jsessionid",
    "asp.net_sessionid",
    "connect.sid",
    "session-token",
    "session_token",
    "auth_token",
    "authtoken",
    "access_token",
    "accesstoken",
    "access-token",
    "refresh-token",
    "refresh_token",
    "refreshtoken",
    "id-token",
    "id_token",
    "idtoken",
    "jwt",
    "token",
    "bearer",
    "x-auth-token",
}
_SESSION_NAME_TOKENS = {"session", "sess", "sid"}

# Names that ride along across a login without being the session credential:
# analytics, CSRF tokens, preferences, load-balancer stickiness, bot checks.
# They are excluded from session tracking unless named explicitly via
# --session-cookie / config session_cookie_names.
_NON_SESSION_EXACT = {
    "_ga",
    "_gid",
    "_gat",
    "_fbp",
    "_fbc",
    "_gcl_au",
    "_gcl_aw",
    "_gcl_dc",
    "_abck",
    "ak_bmsc",
    "bm_mi",
    "bm_sv",
    "bm_sz",
    "datadome",
    "_px2",
    "_px3",
    "_pxhd",
    "reese84",
    "__cf_bm",
    "cf_clearance",
    "incap_ses",
    "visid_incap",
    "csrftoken",
    "csrf-token",
    "csrf_token",
    "csrf",
    "xsrf-token",
    "xsrf_token",
    "x-xsrf-token",
    "_csrf",
    "_token",
    "authenticity_token",
    "theme",
    "lang",
    "language",
    "locale",
    "timezone",
    "tz",
    "currency",
    "country",
    "region",
    "consent",
    "cookie_consent",
    "cookieconsent",
    "gdpr_consent",
    "privacy_consent",
    "prefs",
    "preferences",
    "user_prefs",
    "settings",
    "device_id",
    "visitor_id",
    "client_id",
    "ab_test",
    "experiment",
    "awsalb",
    "awsalbapp",
    "awscbs",
    "serverid",
    "sticky",
}
_NON_SESSION_TOKENS = {
    "csrf",
    "xsrf",
    "csrftoken",
    "consent",
    "analytics",
    "utm",
    "marketing",
    "gdpr",
    "sticky",
    "prefs",
    "preferences",
    "settings",
    "lang",
    "language",
    "locale",
    "theme",
    "timezone",
    "currency",
    "antiforgery",
    "requestverificationtoken",
    "datadome",
}
_NON_SESSION_PREFIXES = ("_gat_", "_gcl_", "_pk_", "_hj", "_px", "utm_", "bigipserver")

DEFAULT_REDIRECT_PARAMS = {
    "next",
    "return",
    "returnurl",
    "return_url",
    "returnto",
    "return_to",
    "continue",
    "redirect",
    "redirect_uri",
    "redirecturi",
    "url",
    "target",
    "dest",
    "destination",
    "callback",
    "callbackurl",
    "callback_url",
    "deeplink",
    "afterlogin",
    "postlogin",
}

PASSWORD_PARAM_NAMES = {"password", "passwd", "pwd", "pass", "user_password", "userpassword"}
TOKEN_IN_QUERY_NAMES = {
    "token",
    "access_token",
    "accesstoken",
    "session",
    "sessionid",
    "session_id",
    "sid",
    "auth",
    "apikey",
    "api_key",
    "secret",
}

_CONFIG_KEYS = {
    "login_paths",
    "logout_paths",
    "mfa_paths",
    "password_reset_paths",
    "refresh_paths",
    "session_cookie_names",
    "redirect_params",
    "password_param_names",
    "success_json_keys",
    "success_statuses",
}
_SUCCESS_JSON_KEY_RE = re.compile(r"[A-Za-z0-9_$\-]+(\.[A-Za-z0-9_$\-]+)*\Z")


def _split_camel(segment: str) -> list[str]:
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", segment)
    spaced = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", " ", spaced)
    return spaced.split()


def name_tokens(name: str) -> set[str]:
    tokens: set[str] = set()
    for piece in re.split(r"[^A-Za-z0-9]+", name):
        if not piece:
            continue
        for part in _split_camel(piece):
            tokens.add(part.lower())
        tokens.add(piece.lower())
    return tokens


def path_segments(path: str) -> list[str]:
    return [seg for seg in path.split("/") if seg]


def path_tokens(path: str) -> set[str]:
    tokens: set[str] = set()
    for segment in path_segments(path):
        decoded = unquote(segment, errors="replace")
        # Strip a trailing .php/.html style suffix per segment for tokenizing,
        # but also keep the whole segment (minus extension) as a token.
        base = (
            decoded.rsplit(".", 1)[0]
            if "." in decoded and decoded.rsplit(".", 1)[1].isalpha()
            else decoded
        )
        tokens.update(name_tokens(base))
        tokens.add(segment.lower())
        tokens.add(decoded.lower())
    return tokens


def valid_success_json_key(value: str) -> bool:
    return bool(_SUCCESS_JSON_KEY_RE.fullmatch(value))


def _norm_path(path: str) -> str:
    normalized = path.strip().lower()
    if len(normalized) > 1:
        normalized = normalized.rstrip("/")
    return normalized or "/"


def _norm_name(name: str) -> str:
    return name.strip().lower()


@dataclass
class ClassifierConfig:
    login_paths: set[str] = field(default_factory=set)
    logout_paths: set[str] = field(default_factory=set)
    mfa_paths: set[str] = field(default_factory=set)
    password_reset_paths: set[str] = field(default_factory=set)
    refresh_paths: set[str] = field(default_factory=set)
    session_cookie_names: set[str] = field(default_factory=set)  # extra, lower-case
    redirect_params: set[str] = field(default_factory=lambda: set(DEFAULT_REDIRECT_PARAMS))
    password_param_names: set[str] = field(default_factory=lambda: set(PASSWORD_PARAM_NAMES))
    # SPA auth endpoints often answer 200 for both outcomes. These optional
    # evidence rules let the user say what counts as success for their app:
    # JSON keys (dotted paths allowed) with a truthy value, and/or exact
    # success statuses below 400.
    success_json_keys: set[str] = field(default_factory=set)  # lower-case, dotted ok
    success_statuses: set[int] = field(default_factory=set)

    def merged(self, other: ClassifierConfig) -> ClassifierConfig:
        return ClassifierConfig(
            login_paths=self.login_paths | other.login_paths,
            logout_paths=self.logout_paths | other.logout_paths,
            mfa_paths=self.mfa_paths | other.mfa_paths,
            password_reset_paths=self.password_reset_paths | other.password_reset_paths,
            refresh_paths=self.refresh_paths | other.refresh_paths,
            session_cookie_names=self.session_cookie_names | other.session_cookie_names,
            redirect_params=self.redirect_params | other.redirect_params,
            password_param_names=self.password_param_names | other.password_param_names,
            success_json_keys=self.success_json_keys | other.success_json_keys,
            success_statuses=self.success_statuses | other.success_statuses,
        )

    def exact_category(self, path: str) -> str | None:
        normalized = _norm_path(path)
        if normalized in self.login_paths:
            return "login"
        if normalized in self.logout_paths:
            return "logout"
        if normalized in self.mfa_paths:
            return "mfa"
        if normalized in self.password_reset_paths:
            return "password_reset"
        if normalized in self.refresh_paths:
            return "refresh"
        return None


def load_config(path: Path) -> ClassifierConfig:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise ValueError(f"cannot read config {path}: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise ValueError(f"config {path} is not valid UTF-8 text: {exc}") from exc
    try:
        document = safe_json.loads(text)
    except RecursionError as exc:
        raise ValueError(f"config {path} is not valid JSON: nested too deeply") from exc
    except ValueError as exc:
        raise ValueError(f"config {path} is not valid JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise ValueError(f"config {path}: top-level value must be an object")
    unknown = set(document) - _CONFIG_KEYS
    if unknown:
        raise ValueError(
            f"config {path}: unknown keys {sorted(unknown)} (allowed: {sorted(_CONFIG_KEYS)})"
        )
    config = ClassifierConfig()
    for key in (
        "login_paths",
        "logout_paths",
        "mfa_paths",
        "password_reset_paths",
        "refresh_paths",
    ):
        values = document.get(key, [])
        if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            raise ValueError(f"config {path}: '{key}' must be a list of strings")
        if any(not v.strip() for v in values):
            raise ValueError(f"config {path}: '{key}' entries must not be empty")
        getattr(config, key).update(_norm_path(v) for v in values)
    for key in ("session_cookie_names", "redirect_params", "password_param_names"):
        values = document.get(key, [])
        if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            raise ValueError(f"config {path}: '{key}' must be a list of strings")
        if any(not v.strip() for v in values):
            raise ValueError(f"config {path}: '{key}' entries must not be empty")
        if key == "session_cookie_names":
            config.session_cookie_names.update(_norm_name(v) for v in values)
        elif key == "redirect_params":
            config.redirect_params.update(_norm_name(v) for v in values)
        else:
            config.password_param_names.update(_norm_name(v) for v in values)
    for key in ("success_json_keys",):
        values = document.get(key, [])
        if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            raise ValueError(f"config {path}: '{key}' must be a list of strings")
        for value in values:
            cleaned = value.strip()
            if not valid_success_json_key(cleaned):
                raise ValueError(
                    f"config {path}: '{key}' entries must be JSON keys or dotted paths"
                )
            config.success_json_keys.add(cleaned.lower())
    for key in ("success_statuses",):
        values = document.get(key, [])
        if not isinstance(values, list) or not all(
            isinstance(v, int) and not isinstance(v, bool) for v in values
        ):
            raise ValueError(f"config {path}: '{key}' must be a list of integers")
        bad = [v for v in values if not 100 <= v < 400]
        if bad:
            raise ValueError(
                f"config {path}: '{key}' entries must be statuses below 400, got {bad}"
            )
        config.success_statuses.update(values)
    return config


def is_session_cookie_name(name: str, config: ClassifierConfig) -> tuple[bool, str]:
    lowered = name.lower()
    if lowered in config.session_cookie_names:
        return True, "named in --session-cookie/config"
    if lowered in _KNOWN_SESSION_NAMES:
        return True, "well-known session cookie name"
    tokens = name_tokens(name)
    if tokens & _SESSION_NAME_TOKENS:
        return True, "name contains a session token"
    if "auth" in tokens and ("token" in tokens or "session" in tokens):
        return True, "name contains an auth token"
    return False, ""


def is_non_session_cookie_name(name: str) -> bool:
    """True for cookie names that are not the auth session credential.

    Anchored on whole names/tokens/prefixes: ``_ga``, ``csrftoken`` and
    ``XSRF-TOKEN`` are excluded, a name that merely contains those letters
    inside a larger token is not.
    """
    lowered = name.strip().lower()
    if lowered in _NON_SESSION_EXACT:
        return True
    if any(lowered.startswith(prefix) for prefix in _NON_SESSION_PREFIXES):
        return True
    tokens = name_tokens(name)
    if tokens & _NON_SESSION_TOKENS:
        return True
    for piece in re.split(r"[^A-Za-z0-9]+", lowered):
        if piece.startswith(("csrf", "xsrf")):
            return True
    return False


def is_tracked_cookie_name(name: str, config: ClassifierConfig) -> bool:
    """Name-based session tracking decision.

    An explicit --session-cookie/config entry always wins. Known
    non-session cookies (analytics, CSRF, preferences, stickiness) are
    never tracked by the name heuristics alone.
    """
    if name.strip().lower() in config.session_cookie_names:
        return True
    if is_non_session_cookie_name(name):
        return False
    return is_session_cookie_name(name, config)[0]


def _segment_base(segment: str) -> str:
    decoded = unquote(segment, errors="replace")
    if "." in decoded and decoded.rsplit(".", 1)[1].isalpha():
        decoded = decoded.rsplit(".", 1)[0]
    return decoded.lower()


def keyword_category(path: str) -> str | None:
    """Category by anchored path tokens, independent of method/status."""
    tokens = path_tokens(path)
    raw_segments = path_segments(path)
    segments = {unquote(seg, errors="replace").lower() for seg in raw_segments}
    if (
        (
            segments
            & {
                "forgot-password",
                "forgotpassword",
                "password-reset",
                "passwordreset",
                "reset-password",
                "resetpassword",
                "forgot_password",
            }
        )
        or tokens & {"forgotpassword", "passwordreset", "resetpassword"}
        or ("password" in tokens and "reset" in tokens)
        or ("forgot" in tokens and "password" in tokens)
    ):
        return "password_reset"
    if (
        tokens & _LOGOUT_TOKENS
        or {"sign", "out"} <= tokens
        or {"log", "out"} <= tokens
        or {"end", "session"} <= tokens
    ):
        return "logout"
    if (tokens & _MFA_TOKENS) or {"two", "factor"} <= tokens:
        return "mfa"
    if (tokens & _REFRESH_TOKENS) and (
        tokens & {"token", "session", "auth", "tokens"} or "refresh" in segments
    ):
        return "refresh"
    # Token endpoints issue the credential a later request presents:
    # /oauth/token, /oauth2/token, /connect/token, /token, /auth/token.
    # A refresh grant to the same path is mapped to token_refresh in
    # classify_event (from its parameters), not treated as a fresh login.
    if "token" in tokens and (
        segments & {"oauth", "oauth2", "connect", "openid"}
        or (raw_segments and _segment_base(raw_segments[-1]) == "token")
    ):
        return "token_endpoint"
    # Authorization endpoints (/authorize, /oauth/authorize,
    # /connect/authorize) start a flow at an identity provider; reaching
    # one is not itself an authentication success at this host.
    if tokens & {"authorize", "authorise", "authorization"}:
        return "authorize"
    # SAML assertion consumer service, and callbacks that name their
    # protocol or login/auth role. A bare /callback (or a payment
    # callback) is not classified: the path alone does not say SSO.
    if "acs" in segments or {"saml", "callback"} <= tokens:
        return "sso_callback"
    if "callback" in tokens and tokens & {"oauth", "oauth2", "sso", "openid", "login", "auth"}:
        return "sso_callback"
    # Spring Security's default client callback is
    # /login/oauth2/code/<registration>, with no "callback" token at all.
    if "code" in segments and tokens & {"oauth", "oauth2", "sso", "openid", "login", "auth"}:
        return "sso_callback"
    if tokens & _LOGIN_TOKENS or {"sign", "in"} <= tokens or {"log", "in"} <= tokens:
        return "login"
    # Bare auth endpoints used as the credential POST itself:
    # /auth, /api/auth. Sub-paths such as /api/auth/session stay unclassified.
    if raw_segments and _segment_base(raw_segments[-1]) == "auth":
        return "login"
    return None


@dataclass(frozen=True)
class EventFacts:
    method: str
    path: str
    status: int | None
    sets_session_cookie: bool
    has_password_field: bool
    redirect_path: str | None  # path of resolved Location, None if no redirect
    tokens_issued: bool  # response JSON has a token-shaped key
    success_evidence: bool = False  # configured/default SPA success evidence
    explicit_failure: bool = False  # JSON status key explicitly false
    # None means "derive from redirect_path" (direct callers); the analyzer
    # passes an explicit host-aware answer (a redirect to a login path on
    # another host is not a bounce back to the login page).
    redirect_to_login: bool | None = None
    # Token endpoints also serve refresh grants. A refresh presentation
    # exchanges an existing credential; it is not a fresh login boundary.
    is_refresh_grant: bool = False


def _is_login_path(path: str, config: ClassifierConfig) -> bool:
    return config.exact_category(path) == "login" or keyword_category(path) == "login"


def classify_event(facts: EventFacts, config: ClassifierConfig) -> tuple[str | None, str | None]:
    """Return (event, outcome). Outcome is success/failure/unknown/requested."""
    exact = config.exact_category(facts.path)
    category = exact or keyword_category(facts.path)
    if category is None:
        return None, None
    status = facts.status
    ok_status = status is not None and 100 <= status < 400

    def authenticated() -> str:
        if status is not None and status >= 400:
            return "failure"
        if not ok_status:
            return "unknown"
        # Strong evidence first: a configured/default success key or an
        # issued token. A fresh anonymous session cookie on a failed login
        # is weak evidence and must not override either an explicit false
        # status key or a bounce back to the login page.
        if facts.success_evidence or facts.tokens_issued:
            return "success"
        if facts.explicit_failure:
            return "failure"
        to_login = facts.redirect_to_login
        if to_login is None:
            to_login = facts.redirect_path is not None and _is_login_path(
                facts.redirect_path, config
            )
        if to_login:
            return "unknown"
        # A redirect to a login path on any host (an identity provider's
        # sign-in page, say) is going to authenticate, not proof that it
        # already did. A session cookie set on that hop is the anonymous
        # pre-auth cookie, not success evidence.
        if facts.redirect_path is not None and _is_login_path(facts.redirect_path, config):
            return "unknown"
        if facts.sets_session_cookie:
            return "success"
        if facts.redirect_path is not None and not _is_login_path(facts.redirect_path, config):
            return "success"
        return "unknown"

    if category == "login":
        is_attempt = facts.method in {"POST", "PUT", "PATCH"} or facts.has_password_field
        if is_attempt:
            return "login_attempt", authenticated()
        return "login_page", None
    if category == "mfa":
        if facts.method in {"POST", "PUT", "PATCH"} or facts.has_password_field:
            return "mfa_step", authenticated()
        return "mfa_page", None
    if category == "logout":
        if facts.explicit_failure:
            return "logout", "failure"
        return "logout", (
            "success"
            if ok_status
            else "failure"
            if status is not None and status >= 400
            else "unknown"
        )
    if category == "password_reset":
        if facts.method in {"POST", "PUT", "PATCH"}:
            if facts.explicit_failure:
                return "password_reset_request", "failure"
            return "password_reset_request", (
                "requested"
                if ok_status
                else "failure"
                if status is not None and status >= 400
                else "unknown"
            )
        return "password_reset_page", None
    if category == "authorize":
        # Reaching the authorization endpoint starts the flow; it does not
        # authenticate anyone at this host by itself.
        return "authorize_request", None
    if category == "token_endpoint":
        if facts.is_refresh_grant:
            return "token_refresh", authenticated()
        return "token_endpoint", authenticated()
    if category == "refresh":
        return "token_refresh", authenticated()
    if category == "sso_callback":
        return "sso_callback", authenticated()
    return None, None


def finding_event_label(event: str | None, outcome: str | None) -> str:
    if event == "login_attempt" and outcome == "success":
        return "login_success"
    if event == "mfa_step" and outcome == "success":
        return "mfa_success"
    if event == "token_endpoint" and outcome == "success":
        return "token_success"
    return event or ""
