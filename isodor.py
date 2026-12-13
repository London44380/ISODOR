#!/usr/bin/env python3
"""ISODOR - authorization-diff checker for IDOR / broken access control,
with optional subdomain enumeration and path brute-forcing.

Modes (combine any number of them in one run):
  --subdomains   DNS-brute-forces <word>.<target host> and reports what resolves
  --paths        HTTP-brute-forces <word> under the target and reports hits
  --diff         replays a list of endpoints with/without credentials and
                 flags where the identity makes no difference (IDOR check)
  -C/--combo     shortcut: one wordlist file, used for --subdomains AND --paths

When --subdomains finds candidates and --paths/--diff also run, isodor opens
an ISCSICSI-style numbered menu on its own (no flag needed) to pick which
subdomain --paths/--diff pivot onto, instead of three independent silos.

--diff optionally collects evidence afterwards: an interactive, selective
download of the flagged responses, in a local "loot" directory (--download).

--auto is the full-auto switch: it skips the subdomain-pivot prompt above
(keeping the original target) and turns --download's selection into a
full-auto grab of every OPEN/SUSPECT/REVIEW candidate, with no menu anywhere.

Authorized security testing only (pentest contract, bug bounty program in
scope, or your own lab). Standard library only, no dependency, Python 3.10+.

Usage:
    python3 isodor.py --target app.example.com --i-am-authorized \\
        --subdomains --paths --diff --endpoints endpoints.txt --auth-cookie 'session=XXXX'
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote, urlencode, urljoin, urlsplit

VERSION = "0.6.5"
USER_AGENT = f"isodor/{VERSION} (authorized security testing)"

# ============================================================== ui / banner
GLYPHS = {
    "I": ["#####", "  #  ", "  #  ", "  #  ", "#####"],
    "S": [" ####", "#    ", " ### ", "    #", "#### "],
    "O": [" ### ", "#   #", "#   #", "#   #", " ### "],
    "D": ["#### ", "#   #", "#   #", "#   #", "#### "],
    "R": ["#### ", "#   #", "#### ", "#  # ", "#   #"],
}
BANNER = "\n".join(" ".join(GLYPHS[ch][row] for ch in "ISODOR") for row in range(5))
BLUES = [17, 24, 31, 38, 45]  # navy -> cyan gradient (256-color palette)


def use_color(stream=sys.stdout) -> bool:
    return hasattr(stream, "isatty") and stream.isatty() and "NO_COLOR" not in os.environ


def paint(text: str, code: int, stream=sys.stdout) -> str:
    return f"\033[38;5;{code}m{text}\033[0m" if use_color(stream) else text


def print_banner(stream=sys.stderr) -> None:
    for i, line in enumerate(BANNER.split("\n")):
        print(paint(line, BLUES[i % len(BLUES)], stream), file=stream)
    print(paint(f"  Authorization-diff & evidence toolkit - v{VERSION}\n", 45, stream), file=stream)


def ok(msg: str) -> None:
    print(paint(f"[+] {msg}", 34))


def warn(msg: str) -> None:
    print(paint(f"[!] {msg}", 142))


def err(msg: str) -> None:
    print(paint(f"[x] {msg}", 160))


def human_size(n: int) -> str:
    size = float(n)
    for unit in ("B", "K", "M", "G", "T"):
        if size < 1024 or unit == "T":
            return f"{int(size)}{unit}" if unit == "B" else f"{size:.1f}{unit}"
        size /= 1024
    return f"{n}B"


# ================================================================== config
AUTH_ERROR = (
    "ERROR: the --i-am-authorized flag is mandatory.\n"
    "This tool must only be used on a system you hold written authorization\n"
    "to test (a pentest contract, an in-scope bug bounty program, or your own\n"
    "lab). Rerun with --i-am-authorized only if that is the case."
)
LEGAL_REMINDER = (
    "You confirm being authorized to test this target. "
    "Any unauthorized use is illegal."
)
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
ALL_METHODS = SAFE_METHODS | {"POST", "PUT", "PATCH", "DELETE"}
LOG_FILE = "authorized_runs.log"


class ConfigError(Exception):
    pass


# A short, generic built-in default so the tool works with zero setup; pass
# --subdomain-wordlist/--path-wordlist/-C with your own (e.g. a SecLists file)
# for real coverage - these defaults are deliberately small.
DEFAULT_SUBDOMAINS = [
    "www", "mail", "webmail", "ftp", "smtp", "pop", "imap", "ns1", "ns2", "dns",
    "api", "app", "dev", "staging", "stage", "test", "qa", "demo", "beta",
    "admin", "portal", "vpn", "remote", "gateway", "gw", "proxy", "cdn",
    "static", "assets", "img", "images", "files", "docs", "wiki", "blog",
    "shop", "store", "git", "gitlab", "forgejo", "jenkins", "ci", "monitor",
    "grafana", "status", "support", "help", "m", "mobile", "secure", "login",
]
DEFAULT_PATHS = [
    "admin", "administrator", "login", "wp-admin", "wp-login.php", "api",
    "api/v1", "backup", "backups", "config", "config.php", ".env", ".git/HEAD",
    "robots.txt", "sitemap.xml", "server-status", "phpinfo.php", "test",
    "debug", "console", "actuator", "actuator/health", "swagger", "swagger-ui",
    "swagger.json", "openapi.json", ".well-known/security.txt", "uploads",
    "files", "private", "internal", "dashboard", "status", "metrics",
    "health", "_profiler", "graphql", ".htaccess", "web.config", "readme.html",
]


def load_wordlist(path: Path | None, default: list[str]) -> list[str]:
    """Reads one entry per line from `path` (blank lines and '#' comments
    skipped), or falls back to `default` if no path was given."""
    if path is None:
        return list(default)
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError as e:
        raise ConfigError(f"Cannot read wordlist {path}: {e}") from e
    words = [ln.strip().lstrip("/") for ln in lines if ln.strip() and not ln.strip().startswith("#")]
    if not words:
        raise ConfigError(f"Wordlist is empty: {path}")
    return words


def ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


@dataclass(frozen=True)
class Endpoint:
    method: str
    url: str
    body: str | None = None


@dataclass
class Config:
    target: str
    endpoints_file: Path | None = None
    baseline_headers: dict = field(default_factory=dict)   # authenticated identity
    variant_headers: dict = field(default_factory=dict)    # empty = unauthenticated
    variant_label: str = "unauthenticated"
    proxy: str | None = None
    insecure: bool = False
    rps: float = 2.0
    timeout: float = 15.0
    size_tolerance: float = 0.02
    max_body: int = 5 * 1024 * 1024
    allow_unsafe: bool = False
    output: Path = Path("report.md")
    download: bool = False
    auto: bool = False
    loot_dir: Path | None = None
    max_loot_bytes: int = 10 * 1024 * 1024
    loot_identity: str = "variant"
    scheme: str = "https"
    login_url: str | None = None
    login_method: str = "POST"
    login_json: bool = False
    login_user_field: str = "username"
    login_pass_field: str = "password"
    login_fields: dict = field(default_factory=dict)
    login_csrf_field: str | None = None
    login_user: str | None = None
    login_pass: str | None = None
    alt_login_user: str | None = None
    alt_login_pass: str | None = None
    mode_diff: bool = False
    anon_only: bool = False  # --diff with no baseline credentials: single anonymous request per endpoint
    mode_subdomains: bool = False
    mode_paths: bool = False
    subdomain_words: list[str] = field(default_factory=list)
    path_words: list[str] = field(default_factory=list)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="isodor",
        description="ISODOR - authorization-diff checker (IDOR / broken access control). "
                    "Authorized testing only.")
    p.add_argument("--target", required=True,
                   help="Host, IP address, or absolute URL in scope, e.g. app.example.com, "
                        "203.0.113.5 or https://app.example.com")
    p.add_argument("--scheme", choices=["http", "https"], default="https",
                   help="Scheme to assume when --target has none, e.g. a bare host or IP (default https)")
    p.add_argument("--i-am-authorized", action="store_true", dest="authorized",
                   help="Confirm you hold written authorization to test the target")
    p.add_argument("--diff", action="store_true",
                   help="Run the authorization-diff check (needs --endpoints and baseline credentials)")
    p.add_argument("--subdomains", action="store_true",
                   help="Enumerate subdomains of the target's hostname by DNS brute force")
    p.add_argument("--paths", action="store_true",
                   help="Brute-force paths/directories on the target over HTTP")
    p.add_argument("-C", "--combo", type=Path, metavar="WORDLIST.txt",
                   help="Shortcut: use this one wordlist for BOTH --subdomains and --paths "
                        "(enables both automatically; a specific --subdomain-wordlist/--path-wordlist "
                        "still overrides it for that one mode)")
    p.add_argument("--subdomain-wordlist", type=Path,
                   help="Custom .txt wordlist for subdomain enumeration, one entry per line")
    p.add_argument("--path-wordlist", type=Path,
                   help="Custom .txt wordlist for path brute-forcing, one entry per line")
    p.add_argument("--endpoints", type=Path, default=None,
                   help="Required with --diff. .txt ('METHOD URL' per line) or .json "
                        "([{method,url,body}])")
    p.add_argument("--auth-header", action="append", default=[], metavar="'Name: value'",
                   help="Baseline identity header for --diff (repeatable). Omit both this and "
                        "--auth-cookie to run --diff with no authentication required: a single "
                        "anonymous request per endpoint instead of a baseline/variant comparison")
    p.add_argument("--auth-cookie", help="Baseline identity Cookie header value for --diff")
    p.add_argument("--alt-header", action="append", default=[], metavar="'Name: value'",
                   help="Second role/user header (repeatable). Omit all --alt-* to compare against no auth")
    p.add_argument("--alt-cookie", help="Second role/user Cookie header value")
    p.add_argument("--alt-label", default="alt-role", help="Name of the second role in the report")
    p.add_argument("--login-url",
                   help="Login endpoint to submit credentials to (absolute URL, or a path "
                        "resolved against --target). With --login-user/--login-pass and/or "
                        "--alt-login-user/--alt-login-pass, isodor performs a real login itself "
                        "and uses the session cookie it gets back, instead of --auth-cookie/"
                        "--alt-cookie. This submits a normal login with credentials you already "
                        "hold and are authorized to use - it is not a login/MFA bypass")
    p.add_argument("--login-method", choices=["GET", "POST"], default="POST",
                   help="HTTP method for the login submission (default POST)")
    p.add_argument("--login-json", action="store_true",
                   help="Send the login fields as a JSON body instead of form-urlencoded")
    p.add_argument("--login-user-field", default="username",
                   help="Login form field name for the username/email (default 'username')")
    p.add_argument("--login-pass-field", default="password",
                   help="Login form field name for the password (default 'password')")
    p.add_argument("--login-field", action="append", default=[], metavar="name=value",
                   help="Extra static login field, e.g. a fixed value some forms require (repeatable)")
    p.add_argument("--login-csrf-field",
                   help="Hidden <input> field name holding a CSRF token: isodor GETs --login-url "
                        "first to read its value (and any cookie that GET itself sets, often tied "
                        "to the token) before posting the login")
    p.add_argument("--login-user",
                   help="Baseline identity: log in with this username/email instead of giving "
                        "--auth-cookie/--auth-header (needs --login-url and --login-pass)")
    p.add_argument("--login-pass",
                   help="Baseline identity: password to log in with (needs --login-url and --login-user)")
    p.add_argument("--alt-login-user",
                   help="Second role: log in with this username/email instead of giving "
                        "--alt-cookie/--alt-header (needs --login-url and --alt-login-pass)")
    p.add_argument("--alt-login-pass",
                   help="Second role: password to log in with (needs --login-url and --alt-login-user)")
    p.add_argument("--proxy", help="Proxy URL, e.g. http://127.0.0.1:8080 (Burp/ZAP)")
    p.add_argument("--insecure", action="store_true",
                   help="Skip TLS verification (needed for Burp/ZAP interception certs)")
    p.add_argument("--rps", type=float, default=2.0, help="Max requests per second (default 2)")
    p.add_argument("--timeout", type=float, default=15.0)
    p.add_argument("--size-tolerance", type=float, default=0.02,
                   help="Relative size difference still treated as 'same' (default 0.02)")
    p.add_argument("--allow-unsafe-methods", action="store_true",
                   help="Also replay POST/PUT/PATCH/DELETE (may cause side effects, replayed twice!)")
    p.add_argument("--output", type=Path, default=Path("report.md"))
    p.add_argument("--download", action="store_true",
                   help="After the diff, open an interactive menu to selectively save the raw "
                        "responses of SUSPECT/REVIEW endpoints as local evidence")
    p.add_argument("--auto", "--full-auto", action="store_true", dest="auto",
                   help="Full-auto: skip every interactive menu. With --subdomains plus "
                        "--paths/--diff, keep the original --target instead of prompting which "
                        "discovered subdomain to pivot onto. With --download, skip the menu and "
                        "save every OPEN/SUSPECT/REVIEW candidate")
    p.add_argument("--loot-dir", type=Path, default=None,
                   help="Where to save evidence (default: ./isodor-loot/<host>)")
    p.add_argument("--max-loot-bytes", type=int, default=10 * 1024 * 1024,
                   help="Cap per saved file, bytes (default 10MiB)")
    p.add_argument("--loot-identity", choices=["baseline", "variant"], default="variant",
                   help="Which identity's response to save: 'variant' (default - the one that "
                        "should have been denied, i.e. the proof) or 'baseline'")
    return p


def _parse_headers(items: list[str], cookie: str | None) -> dict:
    out: dict[str, str] = {}
    for item in items:
        if ":" not in item:
            raise ConfigError(f"Invalid header (expected 'Name: value'): {item.split(':')[0]!r}")
        k, v = item.split(":", 1)
        out[k.strip()] = v.strip()
    if cookie:
        out["Cookie"] = cookie.strip()
    return out


def _parse_kv(items: list[str]) -> dict:
    out: dict[str, str] = {}
    for item in items:
        if "=" not in item:
            raise ConfigError(f"Invalid field (expected 'name=value'): {item!r}")
        k, v = item.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def _extract_input_value(html: str, field_name: str) -> str | None:
    """Best-effort scrape of a hidden <input name="field_name" value="...">
    (attribute order-independent) - used to pull a CSRF token out of a
    login page's HTML."""
    tag = re.search(rf'<input\b[^>]*\bname=["\']{re.escape(field_name)}["\'][^>]*>', html, re.IGNORECASE)
    if not tag:
        return None
    value = re.search(r'\bvalue=["\']([^"\']*)["\']', tag.group(0), re.IGNORECASE)
    return value.group(1) if value else None


def validate_target(target: str, scheme: str = "https") -> str:
    """Accepts a bare host, an IP address, or a full http(s) URL. A target
    with no scheme gets `scheme` (default https) prepended."""
    if "://" not in target:
        target = f"{scheme}://{target}"
    parts = urlsplit(target)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ConfigError("--target must be a host, an IP address, or an absolute http(s) URL")
    return target.rstrip("/")


def log_authorized_run(target: str, path: str = LOG_FILE) -> None:
    stamp = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(f"{stamp}\t{target}\n")


def load_endpoints(path: Path, target: str, allow_unsafe: bool) -> list[Endpoint]:
    """Load endpoints; enforce same-host scope and refuse unsafe methods by default."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as e:
        raise ConfigError(f"Cannot read endpoints file: {e}") from e
    raw: list[dict] = []
    if path.suffix.lower() == ".json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError as e:
            raise ConfigError(f"Invalid JSON: {e}") from e
        if not isinstance(data, list):
            raise ConfigError("JSON endpoints file must be a list")
        for item in data:
            if not isinstance(item, dict) or "url" not in item:
                raise ConfigError("Each JSON endpoint needs at least a 'url'")
            raw.append({"method": item.get("method", "GET"), "url": item["url"], "body": item.get("body")})
    else:
        for n, line in enumerate(text.splitlines(), 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            bits = line.split(None, 1)
            if len(bits) == 1:
                raw.append({"method": "GET", "url": bits[0]})
            elif bits[0].upper() in ALL_METHODS:
                raw.append({"method": bits[0], "url": bits[1].strip()})
            else:
                raise ConfigError(f"Line {n}: expected 'METHOD URL'")
    host = urlsplit(target).netloc.lower()
    result = []
    for r in raw:
        method = str(r["method"]).upper()
        if method not in ALL_METHODS:
            raise ConfigError(f"Unsupported method: {method}")
        if method not in SAFE_METHODS and not allow_unsafe:
            raise ConfigError(
                f"{method} {r['url']}: unsafe method refused (each endpoint is replayed twice). "
                "Use --allow-unsafe-methods if you accept the side effects.")
        url = urljoin(target + "/", str(r["url"]))
        if urlsplit(url).netloc.lower() != host:
            raise ConfigError(f"Out of scope (different host than --target): {url}")
        result.append(Endpoint(method, url, r.get("body")))
    if not result:
        raise ConfigError("No endpoints found")
    return result


def parse_args(argv: list[str] | None = None) -> Config:
    args = build_parser().parse_args(argv)
    if not args.authorized:
        print(AUTH_ERROR, file=sys.stderr)
        raise SystemExit(2)
    try:
        target = validate_target(args.target, args.scheme)
        if args.rps <= 0:
            raise ConfigError("--rps must be > 0")

        mode_subdomains = args.subdomains or args.combo is not None
        mode_paths = args.paths or args.combo is not None
        mode_diff = args.diff

        if mode_subdomains and ip_literal(urlsplit(target).hostname):
            if args.subdomains:
                raise ConfigError("--subdomains needs a hostname target, not a bare IP address")
            mode_subdomains = False  # only implied by -C/--combo: just not applicable to an IP
            warn("Target is a bare IP: skipping subdomain enumeration (-C still runs --paths).")

        if not (mode_diff or mode_subdomains or mode_paths):
            raise ConfigError("Choose at least one mode: --diff, --subdomains, --paths, or -C/--combo")

        if args.auto and not args.download and not (mode_subdomains and (mode_paths or mode_diff)):
            warn("--auto has no effect here: there is no selection menu to skip "
                 "(needs --download, or --subdomains combined with --paths/--diff).")

        subdomain_words = load_wordlist(args.subdomain_wordlist or args.combo,
                                        DEFAULT_SUBDOMAINS) if mode_subdomains else []
        path_words = load_wordlist(args.path_wordlist or args.combo,
                                   DEFAULT_PATHS) if mode_paths else []

        base = _parse_headers(args.auth_header, args.auth_cookie)
        alt = _parse_headers(args.alt_header, args.alt_cookie)
        if mode_diff and args.endpoints is None:
            raise ConfigError("--diff requires --endpoints")

        if bool(args.login_user) != bool(args.login_pass):
            raise ConfigError("--login-user and --login-pass must be given together")
        if bool(args.alt_login_user) != bool(args.alt_login_pass):
            raise ConfigError("--alt-login-user and --alt-login-pass must be given together")
        if (args.login_user or args.alt_login_user) and not args.login_url:
            raise ConfigError("--login-user/--alt-login-user need --login-url")
        if args.login_user and (args.auth_header or args.auth_cookie):
            raise ConfigError("Choose --auth-header/--auth-cookie OR --login-user/--login-pass, not both")
        if args.alt_login_user and (args.alt_header or args.alt_cookie):
            raise ConfigError("Choose --alt-header/--alt-cookie OR --alt-login-user/--alt-login-pass, not both")
        if (args.login_user or args.alt_login_user) and not mode_diff:
            warn("--login-user/--alt-login-user have no effect without --diff.")
        if args.login_json and args.login_method == "GET":
            warn("--login-json has no effect with --login-method GET: a GET login has no body, "
                 "the fields are sent as a query string either way.")
        login_fields = _parse_kv(args.login_field)
        login_url = None
        if args.login_url:
            login_url = args.login_url if "://" in args.login_url else urljoin(target + "/", args.login_url)

        login_requested = bool(args.login_user)
        alt_login_requested = bool(args.alt_login_user)

        # No baseline credentials at all: run anonymous-only (no auth required).
        # Each endpoint gets ONE request, no headers, just classified as
        # OPEN (2xx -> no auth enforced at all) / OK (denied) / INCONCLUSIVE.
        anon_only = mode_diff and not base and not login_requested
        if anon_only and (alt or alt_login_requested):
            warn("--alt-*/--alt-login-* have no effect without baseline credentials "
                 "(--auth-header/--auth-cookie/--login-user): running anonymous-only, every "
                 "endpoint gets a single unauthenticated request.")
        variant_label = "no authentication (anonymous-only check)" if anon_only else (
            args.alt_label if (alt or alt_login_requested) else "unauthenticated")
    except ConfigError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        raise SystemExit(2)
    loot_dir = args.loot_dir or Path("isodor-loot") / re.sub(r"[^A-Za-z0-9._-]", "_", urlsplit(target).netloc)
    return Config(target=target, endpoints_file=args.endpoints, baseline_headers=base,
                  variant_headers=alt, variant_label=variant_label, anon_only=anon_only,
                  proxy=args.proxy, insecure=args.insecure, rps=args.rps, timeout=args.timeout,
                  size_tolerance=args.size_tolerance, allow_unsafe=args.allow_unsafe_methods,
                  output=args.output, download=args.download, auto=args.auto, loot_dir=loot_dir,
                  max_loot_bytes=args.max_loot_bytes, loot_identity=args.loot_identity,
                  scheme=args.scheme, login_url=login_url, login_method=args.login_method,
                  login_json=args.login_json, login_user_field=args.login_user_field,
                  login_pass_field=args.login_pass_field, login_fields=login_fields,
                  login_csrf_field=args.login_csrf_field, login_user=args.login_user,
                  login_pass=args.login_pass, alt_login_user=args.alt_login_user,
                  alt_login_pass=args.alt_login_pass, mode_diff=mode_diff, mode_subdomains=mode_subdomains,
                  mode_paths=mode_paths, subdomain_words=subdomain_words, path_words=path_words)


# ========================================================== http & compare
SUSPECT = "SUSPECT"            # variant got the same access as baseline
REVIEW = "REVIEW"              # variant got 2xx but with different content
OPEN = "OPEN"                  # anon-only: endpoint answered 2xx with NO authentication at all
OK = "OK"                      # variant (or anon request) was denied / redirected
INCONCLUSIVE = "INCONCLUSIVE"  # baseline not usable or network error


@dataclass(frozen=True)
class Observation:
    status: int
    size: int
    body_hash: str
    error: str | None = None


@dataclass(frozen=True)
class Verdict:
    level: str
    reason: str


def is_success(status: int) -> bool:
    return 200 <= status < 300


def is_server_error(status: int) -> bool:
    return 500 <= status < 600


def sizes_similar(a: int, b: int, tolerance: float) -> bool:
    if a == b:
        return True
    biggest = max(a, b)
    return biggest > 0 and abs(a - b) / biggest <= tolerance


def compare(baseline: Observation, variant: Observation, tolerance: float = 0.02) -> Verdict:
    if baseline.error or variant.error:
        return Verdict(INCONCLUSIVE, f"network error ({baseline.error or variant.error})")
    if baseline.status == 0 or variant.status == 0:
        return Verdict(INCONCLUSIVE, "no response")
    if not is_success(baseline.status):
        return Verdict(INCONCLUSIVE, f"baseline not successful (status {baseline.status})")
    if is_server_error(variant.status):
        # A 5xx is a server error, not an access-control decision - treating
        # it as a denial would risk a false negative on a real IDOR that
        # happened to coincide with a rate-limit/WAF/overload response.
        return Verdict(INCONCLUSIVE, f"variant got a server error, not a reliable denial (status {variant.status})")
    if not is_success(variant.status):
        return Verdict(OK, f"variant denied (status {variant.status})")
    if baseline.body_hash and baseline.body_hash == variant.body_hash:
        return Verdict(SUSPECT, "identical status and body hash without baseline credentials")
    if baseline.status == variant.status and sizes_similar(baseline.size, variant.size, tolerance):
        return Verdict(SUSPECT, "same status and near-identical size")
    return Verdict(REVIEW, "variant returned success with different content; check manually")


def classify_anonymous(obs: Observation) -> Verdict:
    """For the no-authentication mode: a single request, no identity to
    compare against - just whether it answers at all without credentials."""
    if obs.error:
        return Verdict(INCONCLUSIVE, f"network error ({obs.error})")
    if obs.status == 0:
        return Verdict(INCONCLUSIVE, "no response")
    if is_success(obs.status):
        return Verdict(OPEN, f"accessible with no authentication at all (status {obs.status})")
    if is_server_error(obs.status):
        return Verdict(INCONCLUSIVE, f"server error, not a reliable denial (status {obs.status})")
    return Verdict(OK, f"denied without authentication (status {obs.status})")


class RateLimiter:
    """Enforces a minimum interval between requests (1/rps)."""

    def __init__(self, rps: float, clock=time.monotonic, sleep=time.sleep):
        self.interval = 1.0 / rps
        self._clock, self._sleep = clock, sleep
        self._next = 0.0
        self._lock = threading.Lock()

    def wait(self) -> None:
        with self._lock:
            now = self._clock()
            if now < self._next:
                self._sleep(self._next - now)
                now = self._next
            self._next = now + self.interval


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # surface 3xx as-is
        return None


class HttpClient:
    def __init__(self, rps=2.0, proxy=None, insecure=False, timeout=15.0, max_body=5 * 1024 * 1024):
        handlers: list = [_NoRedirect()]
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy} if proxy else {}))
        ctx = ssl.create_default_context()
        if insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
        self._opener = urllib.request.build_opener(*handlers)
        self._limiter = RateLimiter(rps)
        self.timeout, self.max_body = timeout, max_body

    def _open(self, method: str, url: str, headers: dict, body: str | None):
        self._limiter.wait()
        hdrs = {"User-Agent": USER_AGENT, **headers}
        data = body.encode() if body is not None else None
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        try:
            return self._opener.open(req, timeout=self.timeout), None
        except urllib.error.HTTPError as e:
            return e, None
        except Exception as e:  # network / TLS / timeout
            return None, type(e).__name__

    def request(self, method: str, url: str, headers: dict, body: str | None = None) -> Observation:
        resp, error = self._open(method, url, headers, body)
        if error:
            return Observation(status=0, size=0, body_hash="", error=error)
        try:
            h, size = hashlib.sha256(), 0
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                size += len(chunk)
                h.update(chunk)
                if size > self.max_body:
                    break
            # Body is discarded chunk by chunk: only length and digest survive.
            return Observation(status=resp.status if hasattr(resp, "status") else resp.code,
                               size=size, body_hash=h.hexdigest())
        finally:
            resp.close()

    def request_to_file(self, method: str, url: str, headers: dict, dest, max_bytes: int):
        """Streams the response body to the file at `dest`, up to max_bytes
        (the connection is still drained past that point, just not written
        further). Returns (status, size_written, sha256_of_written_bytes,
        truncated, error)."""
        resp, error = self._open(method, url, headers, None)
        if error:
            return 0, 0, "", False, error
        try:
            h, size, truncated = hashlib.sha256(), 0, False
            with open(dest, "wb") as fh:
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    if size < max_bytes:
                        room = max_bytes - size
                        fh.write(chunk[:room])
                        h.update(chunk[:room])
                        if len(chunk) > room:
                            truncated = True
                    else:
                        truncated = True
                    size += len(chunk)
            status = resp.status if hasattr(resp, "status") else resp.code
            return status, min(size, max_bytes), h.hexdigest(), truncated, None
        finally:
            resp.close()

    def fetch_text(self, url: str):
        """GET `url`, return (status, cookies_from_set_cookie, body_text,
        error) - used only to pull a CSRF token (and its tied session
        cookie, if any) out of a login page before posting credentials."""
        resp, error = self._open("GET", url, {}, None)
        if error:
            return 0, {}, "", error
        try:
            data = resp.read(self.max_body)
            status = resp.status if hasattr(resp, "status") else resp.code
            charset = resp.headers.get_content_charset() if hasattr(resp.headers, "get_content_charset") else None
            text = data.decode(charset or "utf-8", errors="replace")
            return status, _cookies_from_set_cookie(resp.headers), text, None
        finally:
            resp.close()

    def login(self, method: str, url: str, headers: dict, body: str | None):
        """Like request(), but returns (status, cookies_from_set_cookie,
        error) instead of a body digest - the Set-Cookie header is what an
        auto-login call actually needs."""
        resp, error = self._open(method, url, headers, body)
        if error:
            return 0, {}, error
        try:
            status = resp.status if hasattr(resp, "status") else resp.code
            return status, _cookies_from_set_cookie(resp.headers), None
        finally:
            resp.close()


def _cookies_from_set_cookie(headers) -> dict:
    """Pulls name=value pairs out of every Set-Cookie header, dropping the
    attributes (Path/Domain/Expires/Max-Age/HttpOnly/Secure/SameSite)."""
    cookies: dict[str, str] = {}
    for raw in headers.get_all("Set-Cookie") or []:
        first = raw.split(";", 1)[0].strip()
        if "=" in first:
            k, v = first.split("=", 1)
            cookies[k.strip()] = v.strip()
    return cookies


def auto_login(client: HttpClient, url: str, method: str, user_field: str, user: str,
               pass_field: str, password: str, extra_fields: dict,
               use_json: bool = False, csrf_field: str | None = None) -> dict:
    """Submits a real login with the given credentials and returns a Cookie
    header dict built from the response's Set-Cookie headers. This performs
    a normal login on your behalf, exactly what a browser would send - it
    never guesses or brute-forces credentials and is not a login/MFA
    bypass: you must already hold credentials you are authorized to use.

    If `csrf_field` is given, first GETs `url` to read that field's value
    out of a hidden <input> (a common CSRF-protection pattern) and to pick
    up any cookie that GET itself sets - frequently tied to the token -
    both carried into the POST/GET that follows."""
    fields = dict(extra_fields)
    fields[user_field] = user
    fields[pass_field] = password
    pre_cookies: dict[str, str] = {}
    if csrf_field:
        status, pre_cookies, html, error = client.fetch_text(url)
        if error:
            raise ConfigError(f"Could not fetch the login page for its CSRF token: {error}")
        token = _extract_input_value(html, csrf_field)
        if token is None:
            raise ConfigError(f"--login-csrf-field {csrf_field!r} not found as a hidden input on {url}")
        fields[csrf_field] = token

    headers = {"Cookie": "; ".join(f"{k}={v}" for k, v in pre_cookies.items())} if pre_cookies else {}
    if method.upper() == "GET":
        login_url, body = url + ("&" if "?" in url else "?") + urlencode(fields), None
    elif use_json:
        login_url, body = url, json.dumps(fields)
        headers["Content-Type"] = "application/json"
    else:
        login_url, body = url, urlencode(fields)
        headers["Content-Type"] = "application/x-www-form-urlencoded"

    status, cookies, error = client.login(method.upper(), login_url, headers, body)
    if error:
        raise ConfigError(f"Login request to {url} failed: {error}")
    if status >= 400:
        # A 4xx/5xx is an unambiguous rejection - some apps still set a
        # (e.g. fresh anonymous) cookie on a failed login, which would
        # otherwise look like a successful one here.
        raise ConfigError(
            f"Login to {url} was rejected (status {status}). Check --login-url, "
            "--login-user-field/--login-pass-field (and --login-csrf-field if the form needs "
            "one), and the credentials.")
    all_cookies = {**pre_cookies, **cookies}
    if not all_cookies:
        raise ConfigError(
            f"Login to {url} returned no Set-Cookie (status {status}). Check --login-url, "
            "--login-user-field/--login-pass-field (and --login-csrf-field if the form needs "
            "one), and the credentials.")
    return {"Cookie": "; ".join(f"{k}={v}" for k, v in all_cookies.items())}


def choose(items: list[str], label: str, read_input=input) -> str:
    """ISCSICSI-style numbered menu: pick exactly one item from a list of
    candidates. Auto-picks (no prompt) when there's only one."""
    if len(items) == 1:
        ok(f"Only one {label}: {items[0]}")
        return items[0]
    print(paint(f"Choose a {label}:", 40))
    for i, item in enumerate(items, 1):
        print(f"  {i}. {item}")
    while True:
        choice = read_input(paint("> ", 34)).strip()
        if choice.isdigit() and 1 <= int(choice) <= len(items):
            return items[int(choice) - 1]
        print("Invalid entry.")


def decide_pivot_target(host: str, subdomains: list[dict], auto: bool, wildcard: bool = False,
                        choose_fn=choose) -> str | None:
    """Automatic ISCSICSI-style cascade: as soon as --subdomains finds
    candidates and --paths/--diff also runs in this invocation, this opens
    the picker on its own (no separate flag needed), same as ISCSICSI goes
    straight from discover() to choose() without being asked to. Returns
    the chosen subdomain to pivot onto, or None to keep `host` unchanged.

    `auto` (--auto) skips the prompt entirely, silently, and always keeps
    the original target, for non-interactive/full-auto runs. Without
    `auto`, every other reason to skip the prompt is still explained with a
    message - an empty-handed --subdomains run or a wildcard-DNS result
    look identical to a bug otherwise (no prompt, no explanation)."""
    if auto:
        return None
    if not subdomains:
        warn("No subdomain found: nothing to pivot --paths/--diff onto, keeping the original target.")
        return None
    if wildcard:
        warn("Wildcard DNS: skipping the pivot prompt, the subdomain list isn't reliable enough to pivot onto.")
        return None
    keep = f"keep original target ({host})"
    chosen = choose_fn([e["host"] for e in subdomains] + [keep], "subdomain to pivot --paths/--diff onto")
    return None if chosen == keep else chosen


# ======================================= recon: subdomains & path brute force
def _default_resolver(host: str, timeout: float) -> list[str]:
    socket.setdefaulttimeout(timeout)
    infos = socket.getaddrinfo(host, None)
    return sorted({info[4][0] for info in infos})


def resolve(host: str, timeout: float = 5.0, resolver=None) -> list[str] | None:
    resolver = resolver or _default_resolver
    try:
        return resolver(host, timeout) or None
    except OSError:
        return None


def enumerate_subdomains(base_host: str, words: list[str], scheme: str = "https", rps: float = 2.0,
                         proxy: str | None = None, insecure: bool = False, timeout: float = 5.0,
                         probe: bool = True, resolver=None, http_client=None) -> tuple[list[dict], bool]:
    """DNS-resolves <word>.<base_host> for every word; if `probe`, also makes
    one lightweight GET per resolved name to report an HTTP status. A random,
    unlikely label is tried first to detect wildcard DNS (every name under
    the host resolving), which would otherwise turn every candidate into a
    false positive - the same spirit as checking for a soft-404 below.

    `rps` paces every candidate, whether or not it resolves: pacing only the
    ones that happen to resolve (e.g. only via the HTTP client below) would
    let the - usually much larger - set of failed DNS lookups run at full
    speed, silently defeating --rps for most of this mode's traffic. The
    probing HttpClient (when `probe` is true) gets its own very high cap so
    it doesn't add a second, redundant delay on top of this one."""
    wildcard = resolve(f"{secrets.token_hex(8)}.{base_host}", timeout, resolver) is not None
    if wildcard:
        warn(f"Wildcard DNS on *.{base_host}: every name resolves - results below are unreliable.")
    limiter = RateLimiter(rps)
    client = None
    if probe:
        client = http_client if http_client is not None else HttpClient(1000.0, proxy, insecure, timeout)
    found: list[dict] = []
    try:
        for i, w in enumerate(words, 1):
            limiter.wait()
            candidate = f"{w}.{base_host}"
            ips = resolve(candidate, timeout, resolver)
            if not ips:
                continue
            entry = {"host": candidate, "ips": ips, "status": None, "size": None}
            if client:
                obs = client.request("GET", f"{scheme}://{candidate}/", {})
                entry["status"], entry["size"] = obs.status, obs.size
            found.append(entry)
            extra = f" (HTTP {entry['status']})" if entry["status"] else ""
            ok(f"[{i}/{len(words)}] {candidate} -> {', '.join(ips)}{extra}")
    except KeyboardInterrupt:
        warn(f"Stopped early by Ctrl+C: kept {len(found)} subdomain(s) found "
             f"before word {i}/{len(words)}.")
    return found, wildcard


def brute_force_paths(client: HttpClient, target: str, words: list[str]) -> tuple[list[dict], bool]:
    """GETs target+word for each word. A random, unlikely path is tried first
    to detect a soft-404 (a catch-all page answering 2xx to everything);
    responses identical to that baseline are then filtered out instead of
    flooding the report with the same false positive for every path."""
    probe = client.request("GET", f"{target}/{secrets.token_hex(8)}-isodor-probe", {})
    soft_404 = is_success(probe.status)
    if soft_404:
        warn(f"Soft-404 detected: unknown paths return HTTP {probe.status}. "
             "Responses identical to that baseline are filtered out below.")
    found: list[dict] = []
    warned_server_error = False
    try:
        for i, w in enumerate(words, 1):
            path = "/" + w.lstrip("/")
            obs = client.request("GET", target + path, {})
            if obs.error or obs.status in (0, 404):
                continue
            if is_server_error(obs.status):
                # A 5xx is noise, not a hit - and on a long wordlist it often
                # means the target started throttling/erroring mid-run, which
                # would otherwise flood the report with one meaningless "hit"
                # per remaining word (the up-front soft-404 probe can't catch
                # this since it only runs once, before the brute force starts).
                if not warned_server_error:
                    warn(f"Server error (status {obs.status}) on {path}: the target may be "
                         "rate-limiting or overloaded by this brute-force. Server errors are not "
                         "reported as hits; consider lowering --rps if this keeps happening.")
                    warned_server_error = True
                continue
            if soft_404 and obs.status == probe.status and obs.body_hash == probe.body_hash:
                continue
            found.append({"path": path, "status": obs.status, "size": obs.size})
            ok(f"[{i}/{len(words)}] {path} -> {obs.status} ({human_size(obs.size)})")
    except KeyboardInterrupt:
        warn(f"Stopped early by Ctrl+C: kept {len(found)} path(s) found "
             f"before word {i}/{len(words)}.")
    return found, soft_404


# ===================================================================== report
@dataclass
class Row:
    endpoint: Endpoint
    baseline: Observation
    variant: Observation
    verdict: Verdict


def _cell(s) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def _line(r: Row) -> str:
    b, v = r.baseline, r.variant
    return (f"| {_cell(r.endpoint.method)} | {_cell(r.endpoint.url)} | {b.status} / {b.size} / `{b.body_hash[:12]}` "
            f"| {v.status} / {v.size} / `{v.body_hash[:12]}` | {r.verdict.level} | {_cell(r.verdict.reason)} |")


def render_report(target: str, *, rows: list[Row] | None = None, variant_label: str = "",
                  anon_only: bool = False, loot: list[dict] | None = None,
                  subdomains: list[dict] | None = None, subdomains_wildcard: bool = False,
                  paths: list[dict] | None = None, paths_soft_404: bool = False,
                  pivoted_to: str | None = None,
                  now: dt.datetime | None = None) -> str:
    """Each of `rows`, `subdomains`, `paths` left as None means that mode
    wasn't run (its section is omitted); an empty list means it ran and
    found nothing (its section says so)."""
    now = now or dt.datetime.now(dt.timezone.utc)
    out = ["# ISODOR report", "", f"- Target: {target}",
          f"- Date (UTC): {now.isoformat(timespec='seconds')}", ""]
    if pivoted_to:
        out += [f"- Pivoted: --paths/--diff ran against the discovered subdomain "
               f"`{pivoted_to}` instead of the original target above.", ""]

    if subdomains is not None:
        out += [f"## Subdomains found ({len(subdomains)})", ""]
        if subdomains_wildcard:
            out += ["> Wildcard DNS detected on this host: every name resolves. Treat results with caution.", ""]
        if subdomains:
            out += ["| Subdomain | IP(s) | HTTP |", "|---|---|---|"]
            out += [f"| {_cell(e['host'])} | {', '.join(e['ips'])} | {e['status'] or '-'} |" for e in subdomains]
        else:
            out.append("_None found._")
        out.append("")

    if paths is not None:
        out += [f"## Interesting paths ({len(paths)})", ""]
        if paths_soft_404:
            out += ["> Soft-404 detected on this target: responses identical to it were filtered out.", ""]
        if paths:
            out += ["| Path | Status | Size |", "|---|---|---|"]
            out += [f"| {_cell(e['path'])} | {e['status']} | {human_size(e['size'])} |" for e in paths]
        else:
            out.append("_None found._")
        out.append("")

    if rows is not None:
        counts = {k: sum(1 for r in rows if r.verdict.level == k) for k in (OPEN, SUSPECT, REVIEW, OK, INCONCLUSIVE)}
        out += ["## Authorization diff", ""]
        out += (["- Mode: no authentication required (single anonymous request per endpoint)"] if anon_only
               else [f"- Comparison: baseline (authenticated) vs {variant_label}"])
        out += [
            f"- Endpoints tested: {len(rows)}",
            f"- Open: {counts[OPEN]} | Suspect: {counts[SUSPECT]} | Review: {counts[REVIEW]} | "
            f"OK: {counts[OK]} | Inconclusive: {counts[INCONCLUSIVE]}", "",
            "> Response bodies are neither stored nor reproduced in this table: only status / size / SHA-256 prefix.",
            "> An OPEN or SUSPECT result may be a legitimately public endpoint; each finding needs manual confirmation.", "",
        ]
        header = ["| Method | URL | Baseline (status/size/hash) | Variant (status/size/hash) | Verdict | Reason |",
                  "|---|---|---|---|---|---|"]
        for title, level in (("Open - no authentication needed", OPEN), ("Suspect endpoints", SUSPECT),
                             ("To review", REVIEW), ("Inconclusive", INCONCLUSIVE), ("Properly denied", OK)):
            sel = [r for r in rows if r.verdict.level == level]
            out += [f"### {title} ({len(sel)})", ""]
            out += (header + [_line(r) for r in sel]) if sel else ["_None_"]
            out.append("")

    if loot:
        out += [f"## Evidence saved ({len(loot)})", "",
                "_Files only; content is on disk in the loot directory, never reproduced here._", "",
                "| Method | URL | Identity | Status | Size | SHA-256 | Path |",
                "|---|---|---|---|---|---|---|"]
        for e in loot:
            out.append(f"| {e['method']} | {_cell(e['url'])} | {e['identity']} | {e['status']} | "
                       f"{human_size(e['size'])}{' (truncated)' if e['truncated'] else ''} | "
                       f"`{e['sha256'][:12]}` | `{e['path']}` |")
        out.append("")
    return "\n".join(out)


# ======================================================================= loot
_SAFE = re.compile(r"[^A-Za-z0-9._-]")


def _sanitize_segment(seg: str) -> str:
    seg = _SAFE.sub("_", unquote(seg))
    return "_" if seg in ("", ".", "..") else seg


def relpath_for(method: str, url: str) -> Path:
    """A filesystem-safe relative path for one request, grouped by host then
    method so two targets/methods in the same run never collide. Only
    sanitized segments make it through (no '..' or empty segment survives),
    so this alone can't climb out of the loot dir - safe_dest re-checks that
    anyway, the same belt-and-suspenders way a symlink escape is checked."""
    parts = urlsplit(url)
    host = _sanitize_segment(parts.netloc)
    segs = [_sanitize_segment(s) for s in parts.path.split("/") if s]
    name = segs.pop() if segs else "index"
    if parts.query:
        name += "_q" + hashlib.sha256(parts.query.encode()).hexdigest()[:8]
    return Path(host, method.lower(), *segs, name)


def safe_dest(loot_dir: Path, rel: Path) -> Path | None:
    """Resolves rel under loot_dir; refuses (returns None) anything that
    would land outside it instead of raising, so the caller can just skip
    that one item and keep going."""
    base = loot_dir.resolve()
    dest = (loot_dir / rel).resolve()
    if dest != base and base not in dest.parents:
        return None
    return dest


def select_rows(rows: list[Row], read_input=input) -> list[Row]:
    """Numbered-menu selection over SUSPECT/REVIEW rows - nothing is ever
    downloaded automatically, each item must be picked by hand or with 'a'."""
    candidates = [r for r in rows if r.verdict.level in (OPEN, SUSPECT, REVIEW)]
    if not candidates:
        warn("No OPEN/SUSPECT/REVIEW endpoint to download.")
        return []
    selected: list[Row] = []
    while True:
        print(paint("\nCandidate endpoints (OPEN/SUSPECT/REVIEW only):", 40))
        for i, r in enumerate(candidates, 1):
            mark = "*" if r in selected else " "
            print(f" {mark}{i}. [{r.verdict.level}] {r.endpoint.method} {r.endpoint.url}"
                  f"  ({human_size(r.variant.size)})")
        print("  a. Select/deselect ALL")
        print("  s. Finish selection and download")
        print("  q. Quit without downloading")
        choice = read_input(paint("> ", 34)).strip().lower()
        if choice == "q":
            return []
        if choice == "s":
            return selected
        if choice == "a":
            selected = [] if len(selected) == len(candidates) else list(candidates)
            continue
        if choice.isdigit() and 1 <= int(choice) <= len(candidates):
            r = candidates[int(choice) - 1]
            selected.remove(r) if r in selected else selected.append(r)
            continue
        print("Invalid entry.")


def auto_select_rows(rows: list[Row]) -> list[Row]:
    """Full-auto counterpart to select_rows: every OPEN/SUSPECT/REVIEW
    candidate, no menu, no prompt."""
    candidates = [r for r in rows if r.verdict.level in (OPEN, SUSPECT, REVIEW)]
    if not candidates:
        warn("No OPEN/SUSPECT/REVIEW endpoint to download.")
    return candidates


def download_selected(client: HttpClient, rows: list[Row], loot_dir: Path, headers: dict,
                      identity: str, max_bytes: int) -> list[dict]:
    loot_dir.mkdir(parents=True, exist_ok=True)
    entries: list[dict] = []
    for r in rows:
        dest = safe_dest(loot_dir, relpath_for(r.endpoint.method, r.endpoint.url))
        if dest is None:
            warn(f"Refusing to write outside {loot_dir}: {r.endpoint.url}")
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        status, size, digest, truncated, error = client.request_to_file(
            r.endpoint.method, r.endpoint.url, headers, dest, max_bytes)
        if error:
            warn(f"Download failed for {r.endpoint.url}: {error}")
            dest.unlink(missing_ok=True)
            continue
        entries.append({"method": r.endpoint.method, "url": r.endpoint.url, "identity": identity,
                        "status": status, "size": size, "sha256": digest, "truncated": truncated,
                        "path": str(dest), "saved_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")})
        ok(f"Saved {r.endpoint.method} {r.endpoint.url} -> {dest} "
           f"({human_size(size)}{', truncated' if truncated else ''})")
    (loot_dir / "manifest.json").write_text(json.dumps(entries, indent=2), encoding="utf-8")
    return entries


# ======================================================================== cli
def run(cfg: Config) -> int:
    print(LEGAL_REMINDER)
    log_authorized_run(cfg.target)

    original_target = cfg.target
    client = HttpClient(cfg.rps, cfg.proxy, cfg.insecure, cfg.timeout, cfg.max_body)
    subdomains = subdomains_wildcard = None
    paths_found = paths_soft404 = None
    rows: list[Row] | None = None
    loot: list[dict] = []
    pivoted_to: str | None = None

    if cfg.mode_subdomains:
        warn("Subdomain enumeration generates DNS + HTTP traffic; stay within your program's scope.")
        ok("Press Ctrl+C anytime to stop this scan early and keep what's found so far.")
        host = urlsplit(cfg.target).hostname
        subdomains, subdomains_wildcard = enumerate_subdomains(
            host, cfg.subdomain_words, cfg.scheme, cfg.rps, cfg.proxy, cfg.insecure, cfg.timeout)

        if cfg.mode_paths or cfg.mode_diff:
            chosen = decide_pivot_target(host, subdomains, cfg.auto, bool(subdomains_wildcard))
            if chosen:
                cfg.target = f"{cfg.scheme}://{chosen}"
                pivoted_to = chosen
                ok(f"Pivoting: --paths/--diff will now run against {cfg.target}")

    if cfg.mode_paths:
        warn("Path brute-forcing sends one HTTP request per wordlist entry; stay within your program's scope.")
        ok("Press Ctrl+C anytime to stop this scan early and keep what's found so far.")
        paths_found, paths_soft404 = brute_force_paths(client, cfg.target, cfg.path_words)

    if cfg.mode_diff:
        if cfg.login_user or cfg.alt_login_user:
            warn("Auto-login: submitting a real login with the credentials you provided "
                 "(not a bypass) to obtain a session cookie - only use credentials you are "
                 "authorized to use.")
        try:
            if cfg.login_user:
                cfg.baseline_headers = auto_login(
                    client, cfg.login_url, cfg.login_method, cfg.login_user_field, cfg.login_user,
                    cfg.login_pass_field, cfg.login_pass, cfg.login_fields,
                    use_json=cfg.login_json, csrf_field=cfg.login_csrf_field)
                ok(f"Auto-login succeeded for baseline identity ({cfg.login_user}).")
            if cfg.alt_login_user:
                cfg.variant_headers = auto_login(
                    client, cfg.login_url, cfg.login_method, cfg.login_user_field, cfg.alt_login_user,
                    cfg.login_pass_field, cfg.alt_login_pass, cfg.login_fields,
                    use_json=cfg.login_json, csrf_field=cfg.login_csrf_field)
                ok(f"Auto-login succeeded for variant identity ({cfg.alt_login_user}).")
        except ConfigError as e:
            err(str(e))
            return 2
        try:
            endpoints = load_endpoints(cfg.endpoints_file, cfg.target, cfg.allow_unsafe)
        except ConfigError as e:
            err(str(e))
            return 2
        if cfg.anon_only:
            warn("No authentication required: each endpoint gets a single anonymous request "
                 "(no --diff comparison, since there is no baseline identity).")
        rows = []
        for i, ep in enumerate(endpoints, 1):
            if cfg.anon_only:
                obs = client.request(ep.method, ep.url, {}, ep.body)
                verdict = classify_anonymous(obs)
                rows.append(Row(ep, obs, obs, verdict))
            else:
                base = client.request(ep.method, ep.url, cfg.baseline_headers, ep.body)
                var = client.request(ep.method, ep.url, cfg.variant_headers, ep.body)
                verdict = compare(base, var, cfg.size_tolerance)
                rows.append(Row(ep, base, var, verdict))
            print(f"[{i}/{len(endpoints)}] {ep.method} {ep.url} -> {verdict.level}")

        if cfg.download:
            warn("Evidence download: only save data from a target you are authorized to test. "
                 "Treat the loot directory as sensitive; delete/encrypt it once the engagement is closed.")
            if cfg.auto:
                ok("Full-auto (--auto): grabbing every OPEN/SUSPECT/REVIEW candidate, no prompt.")
                picked = auto_select_rows(rows)
            else:
                picked = select_rows(rows)
            if picked:
                if cfg.anon_only:
                    identity_headers, identity_label = {}, "anonymous"
                else:
                    identity_headers = cfg.variant_headers if cfg.loot_identity == "variant" else cfg.baseline_headers
                    identity_label = cfg.loot_identity
                loot = download_selected(client, picked, cfg.loot_dir, identity_headers,
                                         identity_label, cfg.max_loot_bytes)
    elif cfg.download:
        warn("--download has no effect without --diff: there is nothing to collect evidence from.")

    cfg.output.write_text(render_report(
        original_target, rows=rows, variant_label=cfg.variant_label, anon_only=cfg.anon_only, loot=loot,
        subdomains=subdomains, subdomains_wildcard=bool(subdomains_wildcard),
        paths=paths_found, paths_soft_404=bool(paths_soft404), pivoted_to=pivoted_to), encoding="utf-8")
    ok(f"Report written to {cfg.output}")
    if loot:
        ok(f"Evidence saved under {cfg.loot_dir} ({len(loot)} file(s))")
    return 0


def main(argv: list[str] | None = None) -> int:
    print_banner()
    cfg = parse_args(argv)  # exits with an error if --i-am-authorized is missing
    return run(cfg)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print()
        warn("Interrupted by user.")
        sys.exit(1)
