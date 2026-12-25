"""Console, JSON and offline HTML output. Credentials and response bodies never appear in any."""

from __future__ import annotations

import json
import shlex
from datetime import datetime, timezone
from html import escape

from . import __version__
from .engine import Gate, Result, Run, gates, headers_as
from .identity import ANON, Identity
from .judge import BYPASS, FINDINGS, INCONCLUSIVE, LIKELY, ORDER, REVIEW

COLORS = {BYPASS: "1;31", LIKELY: "33", REVIEW: "36", INCONCLUSIVE: "35"}


def reproduce(result: Result, auth_names: set[str]) -> str:
    """A curl command with the credentials left as placeholders."""
    ex = result.request
    parts = ["curl", "-i"]
    if ex.method != "GET":
        parts += ["-X", ex.method]
    keep = {"content-type", "accept", "x-requested-with"}
    for name, value in headers_as(ex, None, auth_names):
        if name.lower() in keep:
            parts += ["-H", f"{name}: {value}"]
    if result.actor != ANON:
        for name in sorted({n for n, _ in ex.headers if n.lower() in auth_names}) or ["Authorization"]:
            parts += ["-H", f"{name}: <{result.actor} {name}>"]
    if ex.body:
        parts += ["--data-raw", "<captured body>"]
    return " ".join(shlex.quote(p) for p in parts + [ex.url])


def counts(run: Run) -> dict[str, int]:
    """Endpoints per worst verdict."""
    found = [g.worst for g in gates(run)]
    return {kind: found.count(kind) for kind in ORDER if kind in found}


def _by_pair(gate: Gate):
    """Findings with one line per owner/actor pair, worst first."""
    pairs: dict[tuple[str, str], list[Result]] = {}
    for r in gate.findings:
        pairs.setdefault((r.owner, r.actor), []).append(r)
    return [(owner, actor, rs[0], len(rs)) for (owner, actor), rs in pairs.items()]


def console(run: Run, color: bool) -> str:
    def paint(kind: str, width: int = 0) -> str:
        text = kind.ljust(width)
        return f"\033[{COLORS[kind]}m{text}\033[0m" if color and kind in COLORS else text

    lines = []
    ranked = gates(run)
    for gate in ranked:
        if gate.worst not in FINDINGS:
            continue
        name, fix = gate.weakness
        lines += ["", f"{paint(gate.worst)}  {gate.template}", f"  {name}"]
        for owner, actor, best, times in _by_pair(gate):
            proof = f" [{', '.join(best.verdict.evidence)}]" if best.verdict.evidence else ""
            again = f" (x{times})" if times > 1 else ""
            lines.append(f"  {owner} -> {actor}: {best.verdict.reason}{proof}{again}")
        lines.append(f"  Fix: {fix}")
    quiet = [g for g in ranked if g.worst not in FINDINGS]
    if quiet:
        lines += ["", "No finding:"]
        lines += [f"  {paint(g.worst, 13)} {g.template}" for g in quiet]
    summary = ", ".join(f"{n} {kind.lower()}" for kind, n in counts(run).items()) or "nothing tested"
    lines += ["", f"{len(ranked)} endpoints: {summary}. {run.sent} requests sent."]
    if run.skipped:
        left_out = ", ".join(f"{n} {why}" for why, n in run.skipped.most_common())
        lines.append(f"Captured but not tested: {left_out}.")
    lines += [f"Note: {note}" for note in run.notes]
    return "\n".join(lines).lstrip("\n")


def as_dict(run: Run, identities: list[Identity], scope: list[str]) -> dict:
    auth_names = identities[0].auth_names
    out = []
    for gate in gates(run):
        item = {"endpoint": gate.template, "verdict": gate.worst}
        if gate.worst in FINDINGS:
            item["weakness"], item["fix"] = gate.weakness
        item["replays"] = [
            {
                "owner": r.owner, "actor": r.actor, "url": r.request.url, "status": r.status,
                "verdict": r.verdict.kind, "reason": r.verdict.reason, "evidence": r.verdict.evidence,
                **({"reproduce": reproduce(r, auth_names)} if r.verdict.kind in FINDINGS else {}),
            }
            for r in gate.results
        ]
        out.append(item)
    return {
        "tool": "ammit", "version": __version__,
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "scope": scope,
        "identities": [{"name": i.name, "privileged": i.privileged} for i in identities],
        "requests_sent": run.sent, "summary": counts(run), "skipped": dict(run.skipped),
        "notes": run.notes, "endpoints": out,
    }


def as_json(data: dict) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False)


STYLE = """
:root{--bg:#f7f5f0;--card:#fffdf8;--ink:#201c15;--dim:#6c6455;--line:#e0d9ca;--bad:#b3261e;--warn:#8f5a00;--look:#1c6278;--unk:#74499a;--ok:#4c6b3c}
@media(prefers-color-scheme:dark){:root{--bg:#16140f;--card:#1f1c16;--ink:#ece6d8;--dim:#a59c89;--line:#383327;--bad:#ff8a7e;--warn:#ecb457;--look:#7cc7de;--unk:#c9a2e8;--ok:#a3c78e}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 system-ui,sans-serif}
main{max-width:1100px;margin:auto;padding:40px 20px}h1{font:600 32px/1.2 Georgia,serif;margin:0 0 4px}h2{font:600 21px Georgia,serif;margin:40px 0 12px}
p{margin:6px 0}.dim{color:var(--dim)}code,pre{font:13px/1.5 ui-monospace,Consolas,monospace;overflow-wrap:anywhere}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;background:var(--card)}th,td{text-align:left;padding:9px 12px;border:1px solid var(--line);vertical-align:top}th{font-size:13px;color:var(--dim)}td code{white-space:nowrap}
.v{font-size:12px;font-weight:700;white-space:nowrap}.BYPASS{color:var(--bad)}.LIKELY{color:var(--warn)}.REVIEW{color:var(--look)}.INCONCLUSIVE{color:var(--unk)}.ENFORCED,.SHARED,.PUBLIC,.DIFFERENT{color:var(--ok)}
details{background:var(--card);border:1px solid var(--line);border-radius:6px;margin:10px 0;padding:12px 16px}summary{cursor:pointer}summary code{font-size:14px;font-weight:600;margin-left:8px}
pre{white-space:pre-wrap;background:var(--bg);border:1px solid var(--line);border-radius:4px;padding:10px;margin:8px 0 16px}
"""


def _tag(kind: str) -> str:
    return f'<span class="v {escape(kind)}">{escape(kind)}</span>'


def as_html(data: dict) -> str:
    """One self-contained file. Everything from the target is escaped, and no script runs."""
    def e(value) -> str:
        return escape(str(value))

    pairs = list(dict.fromkeys((r["owner"], r["actor"]) for g in data["endpoints"] for r in g["replays"]))
    head = "".join(f"<th>{e(owner)}'s request<br>as {e(actor)}</th>" for owner, actor in pairs)
    rows, details = [], []
    for gate in data["endpoints"]:
        cells = []
        for pair in pairs:
            kinds = [r["verdict"] for r in gate["replays"] if (r["owner"], r["actor"]) == pair]
            cells.append(f"<td>{_tag(min(kinds, key=ORDER.index)) if kinds else ''}</td>")
        rows.append(f"<tr><td><code>{e(gate['endpoint'])}</code></td>{''.join(cells)}</tr>")
        if "fix" not in gate:
            continue
        proof = []
        for r in gate["replays"]:
            if r["verdict"] not in FINDINGS:
                continue
            seen = f" Evidence: <code>{e(', '.join(r['evidence']))}</code>" if r["evidence"] else ""
            proof.append(
                f"<p>{_tag(r['verdict'])} <b>{e(r['owner'])}</b>'s request as <b>{e(r['actor'])}</b>: "
                f"{e(r['reason'])} (HTTP {e(r['status'])}).{seen}</p><pre>{e(r['reproduce'])}</pre>"
            )
        opened = " open" if gate["verdict"] == BYPASS else ""
        details.append(
            f"<details{opened}><summary>{_tag(gate['verdict'])}<code>{e(gate['endpoint'])}</code></summary>"
            f"<p><b>{e(gate['weakness'])}</b></p><p>Fix: {e(gate['fix'])}</p>{''.join(proof)}</details>"
        )
    total = ", ".join(f"{n} {kind.lower()}" for kind, n in data["summary"].items()) or "nothing tested"
    notes = "".join(f"<li>{e(note)}</li>" for note in data["notes"])
    notes = f"<h2>Limits of this run</h2><ul>{notes}</ul>" if notes else ""
    left = "".join(f"<li>{e(n)} {e(why)}</li>" for why, n in data["skipped"].items())
    left = f"<h2>Captured but not tested</h2><ul>{left}</ul>" if left else ""
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Ammit access control report</title><style>{STYLE}</style></head><body><main>
<h1>Access control report</h1>
<p class="dim">{e(', '.join(data['scope']))} | {e(data['generated'])} | {e(data['requests_sent'])} requests | Ammit {e(data['version'])}</p>
<p>{len(data['endpoints'])} endpoints: {e(total)}.</p>
{notes}
<h2>Who can open what</h2><div class="scroll"><table><thead><tr><th>Endpoint</th>{head}</tr></thead><tbody>{''.join(rows)}</tbody></table></div>
<h2>Findings, worst first</h2>{''.join(details) or '<p>None.</p>'}
{left}
</main></body></html>
"""
