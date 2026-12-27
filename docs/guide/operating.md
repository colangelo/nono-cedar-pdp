# Operating the daemon

`nono-cedar-pdp.toml`:

```toml
bind = "127.0.0.1:8181"          # loopback only; a non-loopback bind is a load error
policy_dir = "~/.config/nono-cedar-pdp/policies"
audit_log = "~/.local/state/nono-cedar-pdp/decisions.jsonl"   # created 0600, parents included

[agents]                         # nono approval-backend name -> Cedar Agent
cedar = "claude-code"
cedar-pi = "pi"                  # a Pi profile names its webhook backend "cedar-pi"
```

The shipped pack's read-only git permit names two agents, `claude-code` and `pi`.
Any other agent you map gets the default deny until a policy names it.

An optional `[tls]` table turns the listener into https — see
[Serving https on loopback](https.md). Absent, the daemon serves
plaintext exactly as it always has, and says so in one startup WARN.

A backend name absent from `[agents]` always resolves to the fixed identity
`unknown`, which the shipped baseline pack denies explicitly
(`00-baseline:no-unknown-agents`) — an unmapped backend is a loud deny, never a
quiet pass-through.

Both paths are outside any repository working tree **on purpose** — see
[Keep the policy directory out of the sandbox](security.md#keep-the-policy-directory-out-of-the-sandbox),
which is the page to read before deploying anything.
`nono-cedar-pdp.dev.toml` keeps the repo-relative shape (`./policies`,
`./decisions.jsonl`) for development; `serve` prints a loud `SECURITY:` warning for
every path that resolves inside its working directory, so the dev shortcut cannot be
mistaken for a deployment.

## Endpoints

- `POST /v1/approve` — the decision endpoint. Every request that gets as far as being
  a *question* is answered `200` with an allow or a deny; a malformed body gets *our*
  deny reason rather than axum's `400`, so the reason lands in nono's audit trail.

  Two headers are checked **before** the body is read, because a request that fails
  them cannot have come from nono:

  - `Content-Type: application/json` is required — nono's webhook client always sends
    it. Anything else, or nothing, is `415` and is **not** a decision: no deny reason
    (nono did not ask, so none is owed) and no audit line. Parameters are fine
    (`application/json; charset=utf-8`), and the type is compared case-insensitively.
  - A request carrying an `Origin` header is `403`, even with a correct content-type.
    nono never sends one; a browser always does. The two checks are independent on
    purpose, so neither is load-bearing alone.

  This is what closes the drive-by vector: a CORS-*simple* cross-origin POST — the
  kind a page you merely visit can make without your involvement — may only use
  `text/plain`, `application/x-www-form-urlencoded` or `multipart/form-data`, so
  requiring JSON forces a preflight, and this service sends no CORS headers, so the
  preflight fails and the POST never arrives. Both refusals are logged at `WARN` with
  the observed values, so you can see the endpoint being probed.

  Driving the endpoint by hand? Add the header — one flag:

  ```bash
  curl -s -X POST http://127.0.0.1:8181/v1/approve \
    -H 'Content-Type: application/json' \
    --data @tests/fixtures/git-status.json
  ```

- `GET /healthz` —
  `{"generation":3,"policies":5,"loaded_at":"2026-07-26T18:47:58.792669Z","last_reload":{"outcome":"refused","at":"2026-07-26T19:02:11.401Z"}}`.
  `503` if no policies are loaded, so "PDP broken" is distinguishable from
  "policy said no".

  `last_reload` is `null` until a reload has been attempted, and otherwise reports
  `loaded`, `refused` (the pre-reload trust re-check refused) or `failed` (invalid
  Cedar, an unreadable directory). **Alert on that field, not on the status code.** A
  daemon whose last reload failed still answers `200`, because it is serving correctly
  from its last-known-good set — that is the designed behaviour, and it is fail-closed.
  Reporting unavailable would invite your supervisor to restart it, and the restart
  re-runs the *startup* load against the same broken policy directory, fails and exits,
  after which nono gets connection refused and denies everything. The cure would be far
  worse than the disease, and it would fire exactly when you have just mistyped a policy
  file.

  **This endpoint deliberately reports no path and no reload-error text**, and that is
  not an oversight to be helpfully corrected. It is unauthenticated, like everything on
  the loopback listener, and your policy directory is the exact target of the
  policy-rewrite escalation the isolation checks exist to close; a reload error names the
  file it failed on, which gives away the same thing by another route. A basename or a
  hash is not a middle ground — the set of plausible policy directory paths is small
  enough to enumerate, so neither withholds anything from a local attacker while both
  read as though they do. For the detail, read the audit log's `policy-set` lines or the
  daemon's stdout; both sit behind file permissions.

## Loading policies

Policies live in `policy_dir/*.cedar`, loaded in filename order. A matched policy is
reported as `<file stem>:<@id annotation or ordinal>`, which is what makes a deny
reason actionable:

```
$ cargo run -- check tests/fixtures/git-force-push.json
DENY: denied by 10-git:no-history-rewrites (1497 µs)
```

Two shapes of `*.cedar` file are **skipped, not loaded**: a name starting with `.` or
`#` (`.baseline.cedar`, Emacs's `.#10-git.cedar` lock symlink) and anything that is not
a regular file (a directory named `archive.cedar`). Failing the load on those would
brick every reload for as long as a policy file is open in an editor, so the daemon
passes over them — but never silently: each skip is a WARN naming the path and the
reason, because a skipped file is a policy you wrote that decides nothing. If a
`forbid` of yours is not firing, grep the log for `skipping a *.cedar file`.

Editing a policy file reloads the set in place (~150 ms debounce). A reload that
fails to parse or validate keeps the **last-good** set and does not advance the
generation, so a bad edit mid-session cannot deny-all a running agent. Startup with
an invalid or empty policy directory refuses to run — as does startup with a policy
directory (or policy file) that is group- or world-writable, since another local user
could otherwise add a `permit`.

## The audit log

The audit log carries two record shapes, and every line names its own in `kind`, so a
consumer selects on an explicit value instead of guessing from which keys are present.

Each decision appends one `kind: "decision"` line:

```json
{"kind":"decision","ts":"2026-07-25T14:36:37.569566Z","request_id":"tool-sandbox-approve-git-1784990197567145000",
 "session_id":"35abc0894927242e","backend":"cedar","agent":"claude-code",
 "principal":"Nono::Caller::\"session\"","action":"launchCommand",
 "resource":"git [/private/.../shims/git status]","child_pid":13820,
 "intercept_rule":"status","rule_label":null,"user_agent":"nono-cli/0.69.0",
 "decision":"allow","matched":["10-git:git-read-only"],
 "reason":"permitted by 10-git:git-read-only","eval_us":1670}
```

The key set is identical on every line *of a given kind*, so a consumer can tell "not
known" from "not recorded": a command line carries a null `rule_label`, an endpoint line
a null `intercept_rule`, and a line for a request that never parsed carries nulls for
`child_pid` and both rule fields.

Every load attempt appends a `kind: "policy-set"` line, so each decision can be tied to
the exact policy set that produced it — take the most recent `loaded` line before it:

```json
{"kind":"policy-set","ts":"2026-07-25T14:36:31.101204Z","outcome":"loaded","generation":1,
 "content_hash":"sha256:fa570171a2b4c8423763e6ed7135c4c63f9a6bb5c94ddcaa1923043695df39b5",
 "files":["/Users/you/.config/nono-cedar-pdp/policies/00-baseline.cedar",
          "/Users/you/.config/nono-cedar-pdp/policies/10-git.cedar"],
 "at_risk":false,"reason":null}
```

`outcome` is `loaded`, `refused` (the pre-reload trust re-check refused — see "Keep the
policy directory out of the sandbox") or `failed` (invalid Cedar, an unreadable
directory). The two that adopt nothing carry a null `content_hash` and `files`, because
there is no set to name, and record the generation *still deciding*. `at_risk` says
whether the startup isolation check raised its advisory warnings.

Attempts that adopt nothing are recorded deliberately: a refused reload is the detection
event for someone having changed your policy directory, and stdout is telemetry that
goes wherever you redirected it. This trail sits outside every write grant your nono
profile gives the agent, so an agent that tampers with the policy directory cannot erase
the record of having done so.

`content_hash` is **evidence, not an integrity control**. It is written by the same
process that read the files, so it lets you ask "is the policy directory still what
decided that request" and says nothing whatever about *authorship* — anyone who could
rewrite the policies could also have caused the hash of their version to be recorded.
Policy signing is the control, and is not built yet. Do not treat a matching hash as a
signature.

`user_agent` is what the caller presented, recorded verbatim — **evidence, not
verification**. Browser JavaScript cannot set `User-Agent` at all, so a line whose
agent is absent or unexpected is a signal worth having; a local process running as
your user sets it to anything it likes, so a line whose agent reads `nono-cli/0.81.0`
proves nothing. It does not authenticate the caller and is not a credential.

**Raising the log level puts this content into a stream that has none of the log's
protections.** At the default level the per-decision log line carries the identifiers
and the outcome only — `request_id`, `session_id`, `backend`, the action, allow/deny,
the matched policy ids and the timing — which is enough to correlate it with the audit
line. The rule is not specific to that one line: **every** default-level event about a
request may name identifiers and causes, never request-derived content. The two
refusals are where that bites, and both follow it — the WARN that refuses an ambiguous
endpoint path names the ambiguity it found and the `request_id`, not the path; the WARN
that refuses an unparseable body names our own fixed cause, not serde's error text,
which quotes the offending value verbatim. (Both are still in the deny reason nono
receives and in the audit line — this is about what reaches *stdout*.)

`RUST_LOG=debug` adds a second event, keyed by the same `request_id`, carrying the
resource summary: the command line an agent attempted, or the API path — query string
included — it requested. That is genuinely the first thing you want when a policy will
not match, but **DEBUG output inherits the audit log's sensitivity without its
permissions**: the log is `0600`, while stdout goes wherever you redirected it — a
shared journal, a log aggregator, terminal scrollback. The audit log is unchanged at
any level and remains the complete record.

The log is safe to rotate under a running daemon. An append handle survives a
`rename`, and its writes keep succeeding, so the naive version silently stops
recording anything readable at the configured path while `/healthz` stays green —
which is how a trail detaches without a single error. Before each record the daemon
compares the `(st_dev, st_ino)` of the configured path against the handle it holds and
reopens (0600) if they differ, so `logrotate`, an archiving `mv` or an `rm` all leave
the next decision recorded where the config says. A reopen that cannot succeed keeps
appending to the file already open and logs an error; an in-place truncation is
reported as a shrink. As everywhere in the audit path, none of this can change a
decision.

## Wiring nono to it

Generate a profile skeleton so the base fields are whatever your nono version wants,
then merge in the approval wiring:

```bash
nono profile init cedar-pdp-smoke
```

The `command_policies` block (the full working profile is
[`examples/cedar-pdp-smoke.json`](../../examples/cedar-pdp-smoke.json)):

```json
{
  "command_policies": {
    "approval_backends": {
      "cedar": {
        "type": "webhook",
        "url": "http://127.0.0.1:8181/v1/approve",
        "timeout_secs": 5
      },
      "cedar-or-ask": {
        "type": "chain",
        "mode": "any",
        "backends": ["cedar", "terminal"]
      },
      "cedar-and-ask": {
        "type": "chain",
        "mode": "all",
        "backends": ["cedar", "terminal"]
      },
      "terminal": { "type": "terminal" }
    },
    "approval_defaults": { "backend": "cedar", "timeout_secs": 5 },
    "commands": {
      "git": {
        "from": {
          "session": {
            "sandbox": {
              "fs_read": [".", "/opt/homebrew", "~/.config/git"],
              "fs_write": ["."],
              "fs_read_file": ["~/.gitconfig"]
            }
          }
        },
        "intercept": [
          { "args": ["status"], "action": { "type": "approve", "timeout_secs": 5 } },
          { "args": ["push"], "action": { "type": "approve", "timeout_secs": 5 } }
        ]
      }
    }
  }
}
```

The approval wiring is the interesting half; the `sandbox` grants are just enough for
Homebrew's `git` to run on a Mac (`/opt/homebrew` for its dylibs, the two git config
paths so it does not abort on `~/.gitconfig`). Adjust those for your host — a Linux box
or Apple's `/usr/bin/git` needs different read grants, and `nono run` prints the exact
`--read` flags for whatever it denied.

Validate with `nono profile validate <file>` — nono's own `nono profile schema` is the
authoritative shape. An `intercept` `approve` action carries only `timeout_secs`, with
no `backend` field, so it routes through `approval_defaults.backend`; per-rule backend
routing exists only on invocation-policy rules (`invocation_policy.approve[].backend`).

Then run something intercepted:

```bash
nono run --allow-cwd --profile examples/cedar-pdp-smoke.json -- git status      # allowed by Cedar
nono run --allow-cwd --profile examples/cedar-pdp-smoke.json -- git push --force # denied by Cedar
```

`just smoke` does exactly this against a freshly started daemon and asserts both
decisions appear in the audit log with the expected policy ids. Note what it does *not*
do: it never points the daemon at this repository's `./policies`, because this profile
makes the repository root agent-writable — it copies the pack to
`~/.cache/nono-cedar-pdp/smoke`, proves no write grant reaches it, and reads its
assertions from the configured audit-log path. If nono reports that tool-sandbox is
inactive, run `nono setup` first; `nono why --command git --caller session --profile
cedar-pdp-smoke` shows whether the command policy resolves at all.

The three rollout postures (Cedar first with a prompt as the fallback, Cedar alone, or both)
are a choice of `approval_defaults.backend`: see the table in the
[README](../../README.md#roll-it-out-in-steps). The daemon has no dry-run mode, because nono
already composes backends better than a flag could.

## The verified contract

Read from nono v0.69.0's source, not its docs, re-checked against v0.81.0 (the webhook
headers, the approval types and `just smoke`), and pinned by
[`tests/conformance.rs`](../../tests/conformance.rs), which builds the payloads with the real
`nono` crate's own serde (a dev-dependency only — see
[ADR-001](../adr/ADR-001-rust-and-cedar-crate.md)).

nono `POST`s an envelope wrapping an internally-tagged request. A real `command`
payload — the `args[0]` value below is verbatim from an audit line of the end-to-end
smoke run:

```json
{"backend":"cedar","request":{"capability_type":"command",
 "request_id":"tool-sandbox-approve-git-1784990893285791000","command":"git",
 "args":["/private/tmp/nono-tool-sandbox-13819-1784990893285791000-a4d3bceb3ec061c0/shims/git","status"],
 "caller":"session","intercept_rule":"status","reason":null,
 "child_pid":13820,"session_id":"35abc0894927242e"}}
```

**`args[0]` is not the command name — and what it *is* depends on the launch path.**
`args` is the shim process's raw argv, so `args[0]` is whatever the caller execed with.
When nono launches the command itself it resolves the program with `which` against a
per-run shim directory (`<base>/nono-tool-sandbox-<pid>-<unix nanos>-<hex nonce>/shims/<command>`),
which is the absolute path shown above and changes every run; but a shell *inside* the
sandbox running `git status` execs that same shim with `args[0] = "git"`. So a pattern
anchored over the whole argv matches on one launch path and silently not on another —
nondeterministic, which is worse than consistently failing. The command **name** always
arrives separately, in `command`. This is why the schema exposes `argv_tail` (`args[1..]`)
and has no whole-argv attribute at all — see [Writing policies](writing-policies.md).

and a real `endpoint` payload (the credential proxy hardcodes `session_id: "proxy"`
and `child_pid: 0`):

```json
{"backend":"cedar","request":{"capability_type":"endpoint","request_id":"proxy-endpoint-approval-github-api-1737",
 "route_id":"github-api","upstream":"https://api.github.com","method":"GET",
 "path":"/repos/foo/bar","rule_label":"endpoint_policy.approve[GET /repos/*]",
 "reason":"route requires approval","child_pid":0,"session_id":"proxy"}}
```

We reply with the stable friendly shape, never upstream's internal enum
representation:

```json
{"decision":"allow"}
{"decision":"deny","reason":"denied by 10-git:no-history-rewrites"}
```

Only `command` and `endpoint` ever reach a webhook in nono 0.69: `network` is never
constructed in production code and filesystem `capability` elevation is hardwired to
the terminal backend. Anything else — including a variant a future nono adds — is
classified `Unsupported` and denied. Wire structs deliberately do **not** use
`deny_unknown_fields`, so a nono upgrade that adds a field cannot brick every
decision; drift is caught by the conformance test instead. Config parsing is the
opposite: strict, because a typo in your own security config should fail loudly.
