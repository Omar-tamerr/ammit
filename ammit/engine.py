"""Choose what to replay, replay it, and keep only conclusions the run can support."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from .capture import SAFE_METHODS, Exchange
from .client import BudgetSpent, Client, Response, Scope
from .identity import ANON, Identity, credential_in_url
from .judge import (DIFFERENT, ENFORCED, FINDINGS, INCONCLUSIVE, ORDER, PARTIAL, SAME, Verdict,
                    judge, overlap)

# GET requests that still change something. Replaying logout would end the test session.
DEFAULT_EXCLUDE = r"log-?out|sign-?out|log-?off|delete|remove|destroy|revoke|unsubscribe|deactivate"
DROP_HEADERS = {
    "host", "content-length", "connection", "accept-encoding", "transfer-encoding",
    "if-none-match", "if-modified-since", "if-match", "if-range", "range",
}


@dataclass
class Options:
    methods: tuple[str, ...] = ("GET",)
    exclude: str = DEFAULT_EXCLUDE
    per_endpoint: int = 3
    anonymous: bool = True


@dataclass
class Result:
    owner: str
    actor: str
    request: Exchange
    verdict: Verdict
    status: int = 0
    crosses_privilege: bool = False


@dataclass
class Run:
    results: list[Result] = field(default_factory=list)
    skipped: Counter = field(default_factory=Counter)
    notes: list[str] = field(default_factory=list)
    sent: int = 0


def select(identities: list[Identity], scope: Scope, options: Options) -> tuple[list, Counter]:
    """Pick the requests worth replaying, and count why the rest were left out."""
    exclude = re.compile(options.exclude, re.I) if options.exclude else None
    chosen: list[tuple[Identity, Exchange]] = []
    skipped: Counter = Counter()
    for identity in identities:
        seen, per_template = set(), Counter()
        for ex in identity.exchanges:
            if not scope.allows(ex.url):
                skipped["out of scope"] += 1
            elif ex.method in ("OPTIONS", "CONNECT") or ex.is_static:
                skipped["static or preflight"] += 1
            elif ex.method not in options.methods:
                skipped["state-changing method"] += 1
            elif exclude and exclude.search(ex.url):
                skipped["excluded by pattern"] += 1
            elif credential_in_url(ex.url):
                skipped["credential in the URL"] += 1
            elif not identity.auth_for(ex.host):
                skipped["no credentials for the host"] += 1
            elif not (200 <= ex.status < 300 or ex.status == 304):
                skipped["not a 2xx for its owner in the capture"] += 1
            elif ex.key in seen:
                skipped["duplicate"] += 1
            elif per_template[ex.template] >= options.per_endpoint:
                skipped["over the per-endpoint limit"] += 1
            else:
                seen.add(ex.key)
                per_template[ex.template] += 1
                chosen.append((identity, ex))
    return chosen, skipped


def headers_as(ex: Exchange, identity: Identity | None, auth_names: set[str]) -> list[tuple[str, str]]:
    """The captured headers with the owner's credentials taken out and the actor's put in."""
    auth = identity.auth_for(ex.host) if identity else []
    replaced = {name.lower() for name, _ in auth}
    kept = [
        (n, v) for n, v in ex.headers
        if n.lower() not in DROP_HEADERS and n.lower() not in auth_names and n.lower() not in replaced
    ]
    return kept + auth + [("Accept-Encoding", "identity")]


def scan(identities: list[Identity], client: Client, options: Options, progress=lambda text: None) -> Run:
    # Any header that authenticates one identity must be stripped from everyone's replays.
    auth_names = set().union(*(i.auth_names for i in identities))
    auth_names |= {n.lower() for i in identities for n, _ in i.session or []}
    for identity in identities:
        identity.auth_names = auth_names

    chosen, skipped = select(identities, client.scope, options)
    run = Run(skipped=skipped)
    native = {i.name: {ex.key: ex for ex in i.exchanges} for i in identities}
    proof_of_session: dict[str, Exchange] = {}

    def send(ex: Exchange, who: Identity | None) -> Response:
        return client.send(ex.method, ex.url, headers_as(ex, who, auth_names), ex.body)

    def weigh(owner: Identity, ex: Exchange) -> None:
        safe = ex.method in SAFE_METHODS
        # Repeating a state-changing request as its owner would do the action twice.
        control = send(ex, owner) if safe else Response(ex.status, ex.response)
        anonymous = send(ex, None) if options.anonymous and control.ok else None
        if safe and control.ok and owner.name not in proof_of_session:
            # Only a request that needs the login can show that the login works.
            blank = anonymous if anonymous is not None else send(ex, None)
            same = overlap(ex.response, control.text, blank.text)[0] >= SAME
            if not blank.error and not (blank.ok and same):
                proof_of_session[owner.name] = ex
        if anonymous is not None:
            verdict = judge(ex, control, anonymous, markers=owner.markers, is_anonymous=True)
            run.results.append(Result(owner.name, ANON, ex, verdict, anonymous.status))
        for actor in identities:
            # A privileged identity reading an ordinary user's data is expected.
            if actor is owner or (actor.privileged and not owner.privileged):
                continue
            crosses = owner.privileged and not actor.privileged
            if not control.ok:
                replay = Response(error="not sent")
            elif not actor.auth_for(ex.host):
                replay = Response(error=f"{actor.name} has no session for {ex.host}")
            else:
                replay = send(ex, actor)
            verdict = judge(
                ex, control, replay, markers=owner.markers, anonymous=anonymous,
                native=native[actor.name].get(ex.key), crosses_privilege=crosses,
            )
            run.results.append(Result(owner.name, actor.name, ex, verdict, replay.status, crosses))

    try:
        for n, (owner, ex) in enumerate(chosen, 1):
            progress(f"weighing {n}/{len(chosen)}  {ex.template}")
            weigh(owner, ex)
    except BudgetSpent:
        run.notes.append(f"Stopped at the limit of {client.budget} requests, during request {n} of "
                         f"{len(chosen)}. Raise --max-requests to test the rest.")

    client.budget = client.sent + len(identities)  # the session checks always get to run
    _doubt_dead_sessions(run, identities, proof_of_session, send)
    run.sent = client.sent
    return run


def _still_works(ex: Exchange, fresh: Response) -> bool:
    """An expired session may still answer 200, with a login page."""
    score, size = overlap(ex.response, ex.response, fresh.text)
    return fresh.ok and (not size or score >= PARTIAL)


def _doubt_dead_sessions(run: Run, identities, proof_of_session, send) -> None:
    """A dead session is refused everywhere, which looks exactly like good access control."""
    for identity in identities:
        ex = proof_of_session.get(identity.name)
        if ex is None:
            why = f"no request proved that the session for {identity.name} works"
        elif not _still_works(ex, send(ex, identity)):
            why = f"the session for {identity.name} stopped working during the run"
        else:
            continue
        affected = [r for r in run.results
                    if r.actor == identity.name and r.verdict.kind in (ENFORCED, DIFFERENT)]
        for r in affected:
            r.verdict = Verdict(INCONCLUSIVE, f"{r.verdict.reason}, but {why}")
        run.notes.append(f"{why[0].upper()}{why[1:]}; {len(affected)} refusals were marked inconclusive.")


@dataclass
class Gate:
    """One endpoint and everything the run learned about it."""

    template: str
    results: list[Result]

    @property
    def worst(self) -> str:
        return min((r.verdict.kind for r in self.results), key=ORDER.index)

    @property
    def findings(self) -> list[Result]:
        found = [r for r in self.results if r.verdict.kind in FINDINGS]
        return sorted(found, key=lambda r: ORDER.index(r.verdict.kind))

    @property
    def weakness(self) -> tuple[str, str]:
        """(name, fix) for the finding, by how the check is missing."""
        bad = [r for r in self.findings if r.verdict.kind == self.worst]
        if any(r.actor == ANON for r in bad):
            return ("Missing authentication (CWE-306)",
                    "Require a valid session here, then check that the caller may read the object.")
        if any(r.crosses_privilege for r in bad):
            return ("Broken function level authorization (CWE-285, API5:2023)",
                    "Check the caller's role on the server for this route, and deny by default.")
        if any(r.request.has_object_id for r in bad):
            return ("Broken object level authorization (CWE-639, API1:2023)",
                    "Load the object through the caller's own scope (owner or tenant), not by id alone.")
        return ("Possible missing authorization (CWE-862)",
                "Confirm who should reach this route, then enforce it on the server.")


def gates(run: Run) -> list[Gate]:
    """Endpoints, worst first, then by how many replays got through."""
    grouped = defaultdict(list)
    for result in run.results:
        grouped[result.request.template].append(result)
    out = [Gate(template, results) for template, results in grouped.items()]
    return sorted(out, key=lambda g: (ORDER.index(g.worst), -len(g.findings), g.template))
