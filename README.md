# Ammit

**Browse an app as two users. Ammit replays each one's requests as the other and proves who can read whose data.**

[![CI](https://github.com/Omar-tamerr/ammit/actions/workflows/ci.yml/badge.svg)](https://github.com/Omar-tamerr/ammit/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-none-4c6b3c?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)

Ammit tests for broken access control: IDOR/BOLA, BFLA and missing authentication. In Egyptian myth, Ammit waits beside the scales and devours the hearts that fail the weighing. Here, every request gets weighed.

![Ammit report: a matrix of endpoints against identities, with the findings below](docs/report.png)

## Try it in one minute

There is nothing to install besides Python, and the demo only touches `127.0.0.1`:

```
git clone https://github.com/Omar-tamerr/ammit
cd ammit
python -m ammit demo -o report
```

It starts a small API with five planted access control bugs, scans it as two users, an admin and nobody, and writes `report/report.html`.

## Why another one

Comparing status codes and response lengths is noisy. A public product page looks the same to everyone, and some apps refuse with `200 {"error": "denied"}`. Ammit looks for evidence instead:

- **Proof, not similarity.** `BYPASS` means a value that identifies the owner (their email, say) came back to someone else. Values that were already in the request do not count, because the app may just be echoing them.
- **A fresh control for every test.** The owner's request is replayed first. If that fails, the result is inconclusive, not "secure".
- **Dead sessions are caught.** An expired session is refused everywhere, which looks just like good access control. Ammit checks that each session really works and marks its refusals inconclusive if it does not.
- **Your capture sets the baseline.** If Bob's own browser makes the same request, it is shared by design.

## Use it on a target

**1. Capture.** Log in as each user, click through the app, and save the traffic:

- **Browser:** dev tools > Network > export HAR. Chrome removes cookies and tokens by default, so choose the export *with sensitive data*.
- **Burp:** select the items in Proxy history > right click > *Save items* (keep base64 on).

**2. Check the plan.** This sends nothing:

```
ammit plan --as alice=alice.har --as bob=bob.xml --scope api.example.com
```

**3. Scan.**

```
ammit scan --as alice=alice.har --as bob=bob.xml --as admin=admin.har \
  --privileged admin --marker alice=alice@example.com --marker bob=bob@example.com \
  --scope api.example.com -o report
```

Run `pip install .` to get the `ammit` command, or use `python -m ammit` from the repo.

| Option | Use it when |
|---|---|
| `--marker NAME=VALUE` | Tokens are not JWTs. Give a value only that user's data contains. JWT emails and usernames are picked up automatically. |
| `--session NAME=FILE` | The captured session expired. The file holds `Header: value` lines. |
| `--privileged NAME` | That user has a higher role, so anything others can reach is a function level finding. |
| `--auth-header HEADER` | The app authenticates with a custom header. |
| `--proxy URL` | You want every request in Burp. |
| `--fail-on bypass` | CI should fail when access control breaks. |

## Verdicts

| Verdict | Meaning |
|---|---|
| `BYPASS` | The owner's identifying data came back to another identity, or to nobody at all |
| `LIKELY` | Same content for an object or privileged page, but nothing in it names the owner |
| `REVIEW` | Partly the same, or too little content to tell |
| `INCONCLUSIVE` | The test could not tell, and says why |
| `DIFFERENT` | A 2xx without the owner's content, such as a polite refusal |
| `SHARED` | The other user makes the same request in their own capture |
| `PUBLIC` | The same without a login |
| `ENFORCED` | Refused |

Confirm findings by hand before you report them. Each one comes with a `curl` command that has placeholders for the credentials.

## Safety

- Requests only go to hosts in `--scope`. It is required, checked on every request, and redirects are not followed.
- Only `GET` is replayed by default. Methods that change data need both `--methods` and `--allow-unsafe`, and they really run.
- URLs that look like logout, delete or revoke are never replayed, unless you change `--exclude`.
- Requests are 0.2 seconds apart and stop at 1,000. Change this with `--delay` and `--max-requests`.
- Reports leave out credentials and response bodies, and mask evidence. They do include full URLs, so check those before sharing.
- **HAR files hold live sessions.** Treat them like passwords. The `.gitignore` here already excludes them.

## Limits

- It tests the requests you captured. It does not crawl or guess IDs.
- One-time CSRF tokens, signed requests and credentials in the URL are not refreshed. Requests with credentials in the URL are skipped and counted.
- GraphQL and other APIs that read through `POST` need `--methods POST --allow-unsafe`, and all queries to one URL count as one endpoint. Raise `--per-endpoint` for them.
- WebSockets are not supported.

Working inside Burp? [Autorize](https://github.com/PortSwigger/autorize) checks access control live as you browse. Ammit suits offline captures, several roles at once, CI, and a report you can hand over.

## Tests

```
python -m unittest discover
```

## Legal

Only test systems you own or have written permission to test.

MIT, by [Omar Tamer](https://omar-tamerr.github.io/)
