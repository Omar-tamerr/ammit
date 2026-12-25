"""Command line."""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from pathlib import Path

from . import __version__, report
from .capture import load
from .client import Client, Scope
from .engine import DEFAULT_EXCLUDE, Options, Run, gates, scan, select
from .identity import ANON, MIN_MARKER, Identity, drop_shared_markers, read_session
from .judge import BYPASS, LIKELY
from .lab import Lab


class UsageError(ValueError):
    pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ammit",
        description="Replay captured traffic across identities and prove broken access control (IDOR, BOLA, BFLA).",
        epilog="Only test systems you are authorized to test.",
    )
    parser.add_argument("--version", action="version", version=f"ammit {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    common = argparse.ArgumentParser(add_help=False)
    who = common.add_argument_group("identities")
    who.add_argument("--as", dest="captures", metavar="NAME=FILE", action="append", required=True,
                     help="traffic captured while logged in as NAME (HAR or Burp XML); repeat per user")
    who.add_argument("--session", metavar="NAME=FILE", action="append", default=[],
                     help="file of 'Header: value' lines to use instead of the captured credentials")
    who.add_argument("--marker", metavar="NAME=VALUE", action="append", default=[],
                     help="a value only NAME's data contains (email, phone, account number); repeatable")
    who.add_argument("--privileged", metavar="NAME", action="append", default=[],
                     help="NAME has a higher role than the others (admin, manager)")
    who.add_argument("--auth-header", metavar="HEADER", action="append", default=[],
                     help="another header that carries credentials in this application")
    what = common.add_argument_group("what to test")
    what.add_argument("--scope", metavar="HOST", action="append", required=True,
                      help="host allowed to receive requests: api.example.com, host:8443 or *.example.com")
    what.add_argument("--methods", default="GET", help="comma-separated methods to replay (default: GET)")
    what.add_argument("--allow-unsafe", action="store_true",
                      help="permit methods that change data in --methods; they really run")
    what.add_argument("--exclude", metavar="REGEX", default=DEFAULT_EXCLUDE,
                      help="never replay matching URLs (default covers logout, delete, revoke and similar)")
    what.add_argument("--per-endpoint", type=int, default=3, metavar="N",
                      help="objects to test per endpoint and user (default: 3)")
    what.add_argument("--no-anonymous", action="store_true", help="skip the replay without credentials")

    commands.add_parser("plan", parents=[common], help="show what a scan would replay, without sending anything")
    run = commands.add_parser("scan", parents=[common], help="replay and judge")
    net = run.add_argument_group("network")
    net.add_argument("--delay", type=float, default=0.2, metavar="S", help="seconds between requests (default: 0.2)")
    net.add_argument("--timeout", type=float, default=15, metavar="S", help="seconds per request (default: 15)")
    net.add_argument("--max-requests", type=int, default=1000, metavar="N", help="stop after N (default: 1000)")
    net.add_argument("--proxy", metavar="URL", help="send through a proxy, e.g. http://127.0.0.1:8080 for Burp")
    net.add_argument("--insecure", action="store_true", help="do not verify TLS certificates")
    out = run.add_argument_group("output")
    out.add_argument("-o", "--output", metavar="DIR", help="write report.html and report.json here")
    out.add_argument("--fail-on", choices=("never", "bypass", "likely"), default="never",
                     help="exit with 1 on findings this strong, for CI (default: never)")
    demo = commands.add_parser("demo", help="scan a deliberately broken API on localhost")
    demo.add_argument("-o", "--output", metavar="DIR", help="write report.html and report.json here")
    return parser


def _pair(text: str, flag: str) -> tuple[str, str]:
    name, sep, value = text.partition("=")
    if not sep or not name.strip() or not value.strip():
        raise UsageError(f"{flag} needs NAME=VALUE, got '{text}'")
    return name.strip(), value.strip()


def build_identities(args) -> list[Identity]:
    people: dict[str, Identity] = {}
    for item in args.captures:
        name, path = _pair(item, "--as")
        if name == ANON:
            raise UsageError(f"'{ANON}' is reserved for the replay without credentials")
        people.setdefault(name, Identity(name)).exchanges += load(path, name)

    def known(name: str, flag: str) -> Identity:
        if name not in people:
            raise UsageError(f"{flag} names '{name}', but there is no --as {name}=FILE")
        return people[name]

    for item in args.session:
        name, path = _pair(item, "--session")
        known(name, "--session").session = read_session(path)
    for item in args.marker:
        name, value = _pair(item, "--marker")
        if len(value) < MIN_MARKER:
            raise UsageError(f"marker '{value}' is too short to be proof; use at least {MIN_MARKER} characters")
        known(name, "--marker").markers.add(value)
    for name in args.privileged:
        known(name, "--privileged").privileged = True
    identities = list(people.values())
    for identity in identities:
        identity.auth_names |= {h.lower() for h in args.auth_header}
        identity.learn_markers()
    drop_shared_markers(identities)
    return identities


def build_options(args) -> Options:
    methods = tuple(m.strip().upper() for m in args.methods.split(",") if m.strip())
    unsafe = [m for m in methods if m not in ("GET", "HEAD")]
    if unsafe and not args.allow_unsafe:
        raise UsageError(f"{', '.join(unsafe)} can change data on the target; add --allow-unsafe to confirm")
    if args.per_endpoint < 1:
        raise UsageError("--per-endpoint must be at least 1")
    try:
        re.compile(args.exclude)
    except re.error as exc:
        raise UsageError(f"--exclude is not a valid pattern: {exc}") from exc
    return Options(methods, args.exclude, args.per_endpoint, not args.no_anonymous)


def advice(identities: list[Identity], scope: Scope) -> list[str]:
    """Problems that would quietly weaken a run."""
    out = []
    for i in identities:
        hosts = {ex.host for ex in i.exchanges if scope.allows(ex.url)}
        if not hosts:
            out.append(f"{i.name}'s capture has no requests in scope.")
        elif not any(i.auth_for(h) for h in hosts):
            out.append(f"{i.name}'s capture has no credentials. Browsers strip them from a HAR by default: "
                       f"export it with sensitive data, or pass --session {i.name}=FILE.")
        if not i.markers:
            out.append(f"Nothing identifies {i.name}'s data, so leaks of it cannot reach {BYPASS}. "
                       f"Add --marker {i.name}=VALUE, such as their email.")
    if len(identities) == 1:
        out.append("Only one identity, so only the anonymous replay is possible. Add a second --as.")
    return out


def _warn(text: str) -> None:
    print(text, file=sys.stderr)


def _progress(text: str) -> None:
    if sys.stderr.isatty():
        print(f"\r{text[:78]:<78}\r", end="", file=sys.stderr, flush=True)


def _finish(run: Run, identities: list[Identity], scope: list[str], output: str | None) -> None:
    _progress("")
    print(report.console(run, color=sys.stdout.isatty()))
    if output:
        folder = Path(output)
        folder.mkdir(parents=True, exist_ok=True)
        data = report.as_dict(run, identities, scope)
        (folder / "report.json").write_text(report.as_json(data), encoding="utf-8")
        (folder / "report.html").write_text(report.as_html(data), encoding="utf-8")
        print(f"\nReports: {folder / 'report.html'}, {folder / 'report.json'}")


def cmd_plan(args) -> int:
    scope, identities, options = Scope(args.scope), build_identities(args), build_options(args)
    chosen, skipped = select(identities, scope, options)
    for owner, ex in chosen:
        actors = [i.name for i in identities if i is not owner and (owner.privileged or not i.privileged)]
        if options.anonymous:
            actors.append(ANON)
        print(f"{ex.method} {ex.url}\n    captured from {owner.name}, replayed as {', '.join(actors) or 'nobody'}")
    print(f"\n{len(chosen)} requests selected. Nothing was sent.")
    if skipped:
        print("Left out: " + ", ".join(f"{n} {why}" for why, n in skipped.most_common()) + ".")
    for line in advice(identities, scope):
        _warn(f"Warning: {line}")
    return 0


def cmd_scan(args) -> int:
    scope, identities, options = Scope(args.scope), build_identities(args), build_options(args)
    for line in advice(identities, scope):
        _warn(f"Warning: {line}")
    client = Client(scope, delay=max(args.delay, 0), timeout=args.timeout, budget=args.max_requests,
                    proxy=args.proxy, verify=not args.insecure)
    run = scan(identities, client, options, _progress)
    _finish(run, identities, scope.patterns, args.output)
    if not run.results:
        _warn("Error: nothing was tested.")
        return 2
    failing = {"never": (), "bypass": (BYPASS,), "likely": (BYPASS, LIKELY)}[args.fail_on]
    return 1 if any(g.worst in failing for g in gates(run)) else 0


def cmd_demo(args) -> int:
    with Lab() as lab, tempfile.TemporaryDirectory() as tmp:
        captures = []
        for name in ("alice", "bob", "admin"):
            path = Path(tmp) / f"{name}.har"
            path.write_text(json.dumps(lab.har(name)), encoding="utf-8")
            captures += ["--as", f"{name}={path}"]
        argv = ["scan", *captures, "--privileged", "admin", "--scope", lab.host, "--delay", "0"]
        if args.output:
            argv += ["-o", args.output]
        print(f"Broken API running on {lab.host}. Scanning it as alice, bob, admin and nobody.\n", flush=True)
        return cmd_scan(build_parser().parse_args(argv))


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")  # legacy consoles must not crash the report
    args = build_parser().parse_args(argv)
    try:
        return {"plan": cmd_plan, "scan": cmd_scan, "demo": cmd_demo}[args.command](args)
    except (ValueError, OSError) as exc:
        _warn(f"Error: {exc}")
        return 2
    except KeyboardInterrupt:
        _warn("\nStopped.")
        return 130
