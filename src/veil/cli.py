"""
The ``veil`` command.

    veil start                 run the proxy
    veil setup claude-code     wire a tool to it (also: codex, opencode, all)
    veil unlink all            put every config file back
    veil status                what is wired, and is the proxy up
    veil scan FILE|-           run the detectors over a file, diff, or stdin
    veil rules                 list every detector
    veil stats                 counters from a running proxy
    veil env                   printable exports for anything not covered above
    veil doctor                check the whole setup end to end
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import config
from .detectors import find_all
from .integrations import TOOLS, base_url_for, env_exports
from .policy import MODES
from .rules import ALL_RULES

_NO_COLOR = bool(os.environ.get("NO_COLOR")) or not sys.stdout.isatty()


def _c(text: str, code: str) -> str:
    return text if _NO_COLOR else f"\033[{code}m{text}\033[0m"


def bold(t: str) -> str: return _c(t, "1")
def dim(t: str) -> str: return _c(t, "2")
def green(t: str) -> str: return _c(t, "32")
def yellow(t: str) -> str: return _c(t, "33")
def red(t: str) -> str: return _c(t, "31")
def cyan(t: str) -> str: return _c(t, "36")


_SEV_COLOR = {"critical": red, "high": yellow, "medium": cyan, "low": dim}


def _add_common(parser: argparse.ArgumentParser) -> None:
    """Accept the global flags after the subcommand too.

    ``veil start --port 9000`` is what everyone types; making that an error
    because the flag belongs before the subcommand is a pointless papercut.
    SUPPRESS defaults mean an unset flag here never clobbers the global one.
    """
    parser.add_argument("--host", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    parser.add_argument("--port", type=int, default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    parser.add_argument("--project", action="store_true", default=argparse.SUPPRESS,
                        help=argparse.SUPPRESS)


def _root(args) -> str:
    # Remote server URL takes precedence (Phase 4)
    remote = getattr(args, "remote", None)
    if not remote:
        remote = os.environ.get("VEIL_SERVER_URL") or os.environ.get("VEIL_REMOTE_URL")
    if not remote:
        try:
            from .credentials import get_server_url

            remote = get_server_url()
        except Exception:
            remote = None
    if remote:
        return remote.rstrip("/")
    host = getattr(args, "host", None) or config.host()
    port = getattr(args, "port", None) or config.port()
    reachable = "127.0.0.1" if host in ("0.0.0.0", "::", "") else host
    return f"http://{reachable}:{port}"


def _remote_token(args) -> str | None:
    tok = getattr(args, "token", None)
    if tok:
        return tok.strip()
    tf = getattr(args, "token_file", None)
    if tf:
        try:
            return Path(tf).read_text(encoding="utf-8").strip()
        except OSError:
            return None
    return os.environ.get("VEIL_AUTH_TOKEN")


# =============================================================================
# start
# =============================================================================
def cmd_start(args) -> int:
    import uvicorn

    if args.mode:
        os.environ["VEIL_MODE"] = args.mode
    if args.upstream:
        os.environ["VEIL_UPSTREAM"] = args.upstream

    from . import app as app_module

    policy = app_module.reload_policy()
    host = args.host or config.host()
    port = args.port or config.port()
    tls = config.tls_config()
    behind = config.behind_proxy()

    scheme = "https" if tls else "http"
    print(bold("veil") + dim(f"  {app_module.__version__}"))
    print(f"  listening   {cyan(f'{scheme}://{host}:{port}')}")
    print(f"  dashboard   {cyan(f'{scheme}://{host}:{port}/veil/')}")
    print(f"  mode        {policy.mode}   {dim(f'({len(policy.rules)} detectors active)')}")
    forced = app_module._get_forced_upstream()
    if forced:
        print(f"  upstream    {forced} {dim('(pinned by VEIL_UPSTREAM)')}")
    else:
        print(f"  upstream    {dim('routed per request: anthropic | openai | google | openrouter')}")
    log = config.log_path()
    print(f"  audit log   {log if log else dim('disabled')}")
    if tls:
        print(f"  tls         {cyan(tls['cert'])}")
    elif host not in ("127.0.0.1", "localhost", "::1") and not behind:
        print(yellow("  warning: bound to non-loopback without TLS and not behind proxy (VEIL_BEHIND_PROXY=1)"))
    if behind:
        print(f"  proxy       {dim('behind TLS-terminating proxy (X-Forwarded-Proto trusted)')}")
    print()
    kwargs = {"host": host, "port": port, "log_level": args.log_level, "access_log": False}
    if tls:
        kwargs["ssl_certfile"] = tls["cert"]
        kwargs["ssl_keyfile"] = tls["key"]
    uvicorn.run(app_module.app, **kwargs)
    return 0


# =============================================================================
# setup / unlink / status
# =============================================================================
def _targets(names: list[str]) -> list[str]:
    if not names or "all" in names:
        return list(TOOLS)
    unknown = [n for n in names if n not in TOOLS]
    if unknown:
        raise SystemExit(f"unknown tool(s): {', '.join(unknown)}. Choose from: {', '.join(TOOLS)}, all")
    return names


def cmd_setup(args) -> int:
    # Phase 4 remote handling
    remote = getattr(args, "remote", None)
    token = _remote_token(args)
    team = getattr(args, "team", None)
    insecure = getattr(args, "insecure", False)
    if remote:
        if not insecure and not remote.startswith("https://") and not remote.startswith("http://"):
            print(red(f"remote URL must be https:// (or use --insecure for http): {remote}"))
            return 1
        if not insecure and remote.startswith("http://"):
            print(yellow("warning: remote URL is http, not https — use --insecure to allow"))
        if token:
            try:
                from .credentials import save_credentials

                save_credentials(remote, token, team=team)
                print(dim(f"saved credentials to ~/.veil/credentials.toml ({remote})"))
            except Exception as exc:
                print(red(f"failed to save credentials: {exc}"))
                return 1
    root = _root(args)
    config.ensure_config()
    print(bold("Wiring tools to Veil"), dim(f"({root})"), "\n")
    for name in _targets(args.tools):
        tool = TOOLS[name]
        if args.only_installed and not tool.installed():
            print(f"  {dim('skip')}  {tool.label} {dim('- not detected on this machine')}")
            continue
        result = tool.apply(base_url_for(name, root), project=args.project)
        mark = green("ok") if result.changed else dim("--")
        print(f"  {mark}    {bold(tool.label)}  {result.message}")
        print(f"        {dim(str(result.path))}")
        if result.backup:
            print(f"        {dim('backup: ' + str(result.backup))}")
    print()
    print(dim("Restart the tool so it picks up the new configuration."))
    print(dim("Anything else: ") + cyan("veil env"))
    return 0


def cmd_unlink(args) -> int:
    print(bold("Removing Veil from tool configs"), "\n")
    for name in _targets(args.tools):
        result = TOOLS[name].revoke(project=args.project)
        mark = green("ok") if result.changed else dim("--")
        print(f"  {mark}    {bold(TOOLS[name].label)}  {result.message}")
    return 0


def cmd_status(args) -> int:
    root = _root(args)
    print(bold("Proxy"))
    health = _get(f"{root}/veil/health")
    if health:
        print(f"  {green('running')}  {root}  mode={health.get('mode')}  "
              f"vault={health.get('vault_entries')} entries")
        stats = _get(f"{root}/veil/stats") or {}
        print(dim(f"  {stats.get('requests', 0)} requests · "
                  f"{stats.get('leaks_caught', 0)} leaks caught · "
                  f"{stats.get('requests_blocked', 0)} blocked"))
    else:
        print(f"  {red('not running')}  {dim(root)}   start it with " + cyan("veil start"))

    print()
    print(bold("Tools"))
    for tool in TOOLS.values():
        wired = tool.status(project=args.project)
        if wired and root in wired:
            print(f"  {green('wired')}    {tool.label:<14} {dim(wired)}")
        elif wired:
            print(f"  {yellow('other')}    {tool.label:<14} {dim(wired)}")
        else:
            found = "installed" if tool.installed() else "not detected"
            print(f"  {dim('off')}      {tool.label:<14} {dim(found)}")
    print()
    print(bold("Config"))
    print(f"  {config.CONFIG_PATH} {dim('' if config.CONFIG_PATH.exists() else '(defaults; run `veil setup`)')}")
    return 0


# =============================================================================
# scan
# =============================================================================
# Inline escape hatch, the same idea as gitleaks' allow comment. Scan-only: it
# deliberately has no effect on the proxy, where the "comment" would be
# attacker-supplied text inside somebody's prompt.
ALLOW_COMMENT = "veil:allow"

# Directories that are never worth scanning and would dominate the output.
_SKIP_DIRS = frozenset({
    ".git", "__pycache__", "node_modules", ".venv", "venv", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", "dist", "build", ".next", "target",
    ".terraform", "vendor", ".idea", ".gradle",
})


def cmd_scan(args) -> int:
    policy = config.load_policy()
    excludes = list(getattr(args, "exclude", None) or [])
    results: list[dict] = []
    total = 0

    for source, text in _inputs(args.paths, excludes):
        line_starts = _line_index(text)
        findings = [
            f for f in find_all(text, rules=policy.rules)
            if ALLOW_COMMENT not in _line_text(text, line_starts, _line_of(line_starts, f.start))
        ]
        if not findings:
            if not args.quiet and not args.json:
                print(f"{green('clean')}  {source}")
            continue
        total += len(findings)
        if args.json:
            results.extend(
                {"file": source, "line": _line_of(line_starts, f.start), "type": f.type,
                 "category": f.category, "severity": f.severity, "label": f.label,
                 "preview": _preview(f.value)}
                for f in findings
            )
            continue
        print(f"{red('found')}  {bold(source)}  {len(findings)} finding(s)")
        for f in findings:
            line = _line_of(line_starts, f.start)
            color = _SEV_COLOR.get(f.severity, dim)
            print(f"   {source}:{line}  {color(f.severity):<9} {f.label or f.type} "
                  f"{dim('[' + f.type + ']')}  {dim(_preview(f.value))}")

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        print()
        if total:
            print(red(f"{total} finding(s)."), dim("Nothing was modified; this is a read-only scan."))
        else:
            print(green("No secrets or PII detected."))
    return 1 if (total and args.strict) else 0


def _inputs(paths: list[str], excludes: list[str] | None = None):
    excludes = excludes or []
    if not paths or paths == ["-"]:
        yield "<stdin>", sys.stdin.read()
        return
    for p in paths:
        path = Path(p)
        candidates = sorted(path.rglob("*")) if path.is_dir() else [path]
        for child in candidates:
            if not child.is_file() or _skipped(child, excludes):
                continue
            text = _read_text(child)
            if text is not None:
                yield str(child), text


def _skipped(path: Path, excludes: list[str]) -> bool:
    if any(part in _SKIP_DIRS for part in path.parts):
        return True
    return any(path.match(pattern) or pattern in str(path) for pattern in excludes)


def _read_text(path: Path) -> str | None:
    """Read a file as text, skipping anything binary or implausibly large."""
    try:
        if path.stat().st_size > 4_000_000:
            return None
        raw = path.read_bytes()
    except OSError as exc:
        print(red(f"cannot read {path}: {exc}"), file=sys.stderr)
        return None
    if b"\x00" in raw[:8192]:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _line_text(text: str, idx: list[int], line: int) -> str:
    start = idx[line - 1]
    end = idx[line] if line < len(idx) else len(text)
    return text[start:end]


def _line_index(text: str) -> list[int]:
    idx, pos = [0], 0
    for line in text.splitlines(keepends=True):
        pos += len(line)
        idx.append(pos)
    return idx


def _line_of(idx: list[int], offset: int) -> int:
    lo, hi = 0, len(idx) - 1
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if idx[mid] <= offset:
            lo = mid
        else:
            hi = mid - 1
    return lo + 1


def _preview(value: str) -> str:
    """Never print the whole thing, even in a local terminal - scan output ends
    up pasted into issues and CI logs."""
    if len(value) <= 8:
        return "***"
    return f"{value[:3]}…{value[-2:]}"


# =============================================================================
# rules / stats / env / config / doctor
# =============================================================================
def cmd_rules(args) -> int:
    policy = config.load_policy()
    active = {r.name for r in policy.rules}
    rows = [r for r in ALL_RULES if not args.category or r.category == args.category]
    if args.json:
        print(json.dumps([
            {"name": r.name, "category": r.category, "label": r.label, "severity": r.severity,
             "checksum_validated": r.validator is not None, "default_on": r.default_on,
             "active": r.name in active, "tags": list(r.tags)}
            for r in rows
        ], indent=2))
        return 0
    print(bold(f"{len(rows)} detectors"), dim(f"({len(active)} active under the current policy)\n"))
    for category in ("secret", "pii"):
        subset = [r for r in rows if r.category == category]
        if not subset:
            continue
        print(bold(category.upper()))
        for r in subset:
            on = green("on ") if r.name in active else dim("off")
            check = cyan("✓ checksum") if r.validator is not None else dim("  regex   ")
            color = _SEV_COLOR.get(r.severity, dim)
            print(f"  {on}  {r.name:<24} {color(r.severity):<9} {check}  {dim(r.label)}")
        print()
    return 0


def cmd_stats(args) -> int:
    data = _get(f"{_root(args)}/veil/stats")
    if not data:
        print(red("Veil is not running."), dim("Start it with `veil start`."))
        return 1
    print(json.dumps(data, indent=2))
    return 0


def cmd_env(args) -> int:
    for line in env_exports(_root(args)):
        print(line)
    return 0


def cmd_config(args) -> int:
    path = config.ensure_config(force=args.reset)
    if args.show:
        print(path.read_text())
    else:
        print(path)
    return 0


def cmd_doctor(args) -> int:
    root = _root(args)
    ok = True
    print(bold("veil doctor\n"))

    health = _get(f"{root}/veil/health")
    ok &= _check("proxy reachable", bool(health), root if health else f"{root} refused the connection")
    if health:
        _check("mode", health.get("mode") in MODES, str(health.get("mode")))

    from .detectors import find_all as _f
    probe = "sk-ant-api03-" + "Qx7Rm2Kd9Wf4Nb8Lz3Yc6Vh1Tj5Pg0Ae" * 3
    ok &= _check("secret detection", any(f.category == "secret" for f in _f(probe)), "synthetic key caught")
    ok &= _check("checksum PII", any(f.type == "credit_card" for f in _f("4242 4242 4242 4242")),  # veil:allow
                 "Luhn-validated card caught")
    ok &= _check("false positives", _f("refactor the auth module and the token bucket") == [],
                 "ordinary prose stays clean")

    wired_count = 0
    for name, tool in TOOLS.items():
        wired = tool.status(project=args.project)
        if wired and root in wired:
            wired_count += 1
        # Not wiring a tool you do not use is a choice, not a fault.
        _check(f"{tool.label} wired", bool(wired and root in wired),
               wired or f"optional - run `veil setup {name}`", optional=True)

    print()
    if not ok:
        print(yellow("Some checks did not pass (see above)."))
    elif not wired_count:
        print(yellow("Veil is healthy but no tool is pointed at it yet:"), cyan("veil setup"))
    else:
        print(green(f"All good. {wired_count} tool(s) wired."))
    return 0 if ok else 1


def _check(label: str, passed: bool, detail: str = "", optional: bool = False) -> bool:
    mark = green("✓") if passed else (dim("–") if optional else red("✗"))
    print(f"  {mark}  {label:<24} {dim(detail)}")
    return passed


def _get(url: str) -> dict | None:
    try:
        import httpx
        r = httpx.get(url, timeout=2.0)
        return r.json() if r.status_code == 200 else None
    except Exception:
        return None


# =============================================================================
# service (autostart at login/boot)
# =============================================================================
def cmd_service(args) -> int:
    from . import service as svc

    action = getattr(args, "service_command", None)
    if not action:
        print("usage: veil service {install,uninstall,status}")
        return 1

    backend = svc.get_service()
    print(dim(f"backend: {backend.backend}"), "\n")

    if action == "install":
        host, port = args.host or config.host(), args.port or config.port()
        config.ensure_config()
        result = backend.install(host, port)
    elif action == "uninstall":
        result = backend.uninstall()
    elif action == "status":
        result = backend.status()
    else:  # pragma: no cover - argparse constrains this
        return 1

    mark = green("✓") if result.ok else (yellow("–") if action != "install" else red("✗"))
    print(f"  {mark}  {result.message}")
    if result.detail:
        print(f"     {dim(result.detail)}")
    if action == "install" and result.ok:
        print()
        print(dim("Logs: ") + cyan(backend.logs_hint()))
        print(dim("Stop it any time with: ") + cyan("veil service uninstall"))
    return 0 if (result.ok or action == "status") else 1


# =============================================================================
# parser
# =============================================================================
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="veil",
        description="Localhost redaction proxy for AI coding tools.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument("--host", help="bind address (default 127.0.0.1)")
    p.add_argument("--port", type=int, help="port (default 8788)")
    p.add_argument("--project", action="store_true",
                   help="use per-project config files instead of the ones in $HOME")
    sub = p.add_subparsers(dest="command")

    s = sub.add_parser("start", help="run the proxy")
    _add_common(s)
    s.add_argument("--mode", choices=MODES, help="override VEIL_MODE for this run")
    s.add_argument("--upstream", help="pin every route to one upstream base URL")
    s.add_argument("--log-level", default="warning")
    s.set_defaults(func=cmd_start)

    s = sub.add_parser("setup", help="point tools at Veil")
    _add_common(s)
    s.add_argument("tools", nargs="*", help=f"{', '.join(TOOLS)}, or all (default)")
    s.add_argument("--only-installed", action="store_true", help="skip tools not found on this machine")
    s.add_argument("--remote", help="remote Veil server URL (https://veil.internal:8443)")
    s.add_argument("--token", help="Veil auth bearer token (veil_...)")
    s.add_argument("--token-file", help="file containing Veil auth token")
    s.add_argument("--team", help="team slug for audit attribution")
    s.add_argument("--insecure", action="store_true", help="allow http remote (dev only)")
    s.set_defaults(func=cmd_setup)

    s = sub.add_parser("unlink", help="remove Veil from tool configs")
    _add_common(s)
    s.add_argument("tools", nargs="*", help=f"{', '.join(TOOLS)}, or all (default)")
    s.set_defaults(func=cmd_unlink)

    s = sub.add_parser("status", help="show proxy and tool wiring state")
    _add_common(s)
    s.set_defaults(func=cmd_status)

    s = sub.add_parser("scan", help="scan files, a directory, or stdin for secrets and PII")
    _add_common(s)
    s.add_argument("paths", nargs="*", help="files/directories, or - for stdin")
    s.add_argument("--strict", action="store_true", help="exit 1 when anything is found (for CI)")
    s.add_argument("--quiet", "-q", action="store_true", help="only print files with findings")
    s.add_argument("--json", action="store_true", help="machine-readable output")
    s.add_argument("--exclude", action="append", metavar="GLOB",
                   help="skip paths matching this glob (repeatable)")
    s.set_defaults(func=cmd_scan)

    s = sub.add_parser("rules", help="list detectors")
    _add_common(s)
    s.add_argument("--category", choices=("secret", "pii"))
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_rules)

    s = sub.add_parser("stats", help="counters from a running proxy")
    _add_common(s)
    s.set_defaults(func=cmd_stats)

    s = sub.add_parser("env", help="print shell exports for any other client")
    _add_common(s)
    s.set_defaults(func=cmd_env)

    s = sub.add_parser("config", help="create or show ~/.veil/config.toml")
    _add_common(s)
    s.add_argument("--show", action="store_true")
    s.add_argument("--reset", action="store_true", help="overwrite with the annotated default")
    s.set_defaults(func=cmd_config)

    s = sub.add_parser("doctor", help="verify the whole setup")
    _add_common(s)
    s.set_defaults(func=cmd_doctor)

    s = sub.add_parser("service", help="run veil automatically at login/boot")
    _add_common(s)
    s.set_defaults(func=cmd_service)
    svc_sub = s.add_subparsers(dest="service_command")

    svc_install = svc_sub.add_parser("install", help="register and start the autostart service")
    # SUPPRESS defaults, same reasoning as _add_common: an unset flag here must
    # not clobber `veil --port 9000 service install`, which sets it upstream.
    svc_install.add_argument("--host", default=argparse.SUPPRESS, help="bind address (default 127.0.0.1)")
    svc_install.add_argument("--port", type=int, default=argparse.SUPPRESS, help="port (default 8788)")

    svc_sub.add_parser("uninstall", help="stop and remove the autostart service")
    svc_sub.add_parser("status", help="is the autostart service registered and running")

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
