# Security model

## Keep the policy directory out of the sandbox

**The policy directory is hot-reloaded, so write access to it is write access to every
decision this daemon will make.** Dropping `permit (principal, action, resource);` into
any `*.cedar` file there is adopted after the ~150 ms debounce with nothing but an INFO
line. The audit log is the compensating control for an unauthenticated webhook, so write
access to *it* is the ability to truncate or forge the record of what was decided. This
is not theoretical: with the old `policy_dir = "./policies"` default, a process **inside
the nono sandbox** overwrote both starter policies through the smoke profile's own
grants, the PDP reloaded them, and a `git push --force` that had been denied came back
`allow`.

**The one control that prevents this is your nono profile.** Not file permissions: nono's
sandboxes are path-based — Seatbelt on macOS, Landlock on Linux — and neither changes
uid, so a command nono launches runs as the *same user* as this daemon. Every mode bit
the daemon could set, it sets against *other* users; against the sandboxed agent they buy
nothing. So the rule is:

> The policy directory and the audit log must never sit inside a path the sandbox profile
> grants write access to — and if you configured `[tls]`, the private key must never sit
> inside a path it grants **read** access to.

### Checking your own profile against that rule

Two places grant writes, and only one of them shows up in the resolved profile:

```bash
# 1. Session-sandbox grants, fully resolved: filesystem.allow / .write / .allow_file /
#    .write_file, workdir.access ("readwrite" grants the cwd of `nono run`), --allow-cwd,
#    and anything a `groups.include` entry adds.
nono profile show <profile> --format manifest \
  | jq -r '.filesystem.grants[] | select(.access | test("write")) | "\(.access)\t\(.path)"'

# 2. Per-command sandbox grants. These are NOT in the resolved manifest (verified against
#    nono 0.69.0), so read them out of the profile itself. A "." here is relative to the
#    command's working directory.
jq -r '.command_policies.commands // {} | to_entries[] as $c
       | $c.value.from // {} | to_entries[]
       | "\($c.key) from \(.key): fs_write=\(.value.sandbox.fs_write // [])"
         + " fs_write_file=\(.value.sandbox.fs_write_file // [])"' <profile>
```

Then check that neither your `policy_dir` nor your `audit_log` is one of those paths or
underneath one. `just smoke` runs exactly this comparison as an assertion, against
`examples/cedar-pdp-smoke.json`, before it starts the daemon — that profile grants the
sandboxed `git` `fs_write: ["."]` **and** `workdir.access: "readwrite"`, so the repository
root is agent-writable and the smoke daemon's state deliberately lives elsewhere
(`~/.cache/nono-cedar-pdp/smoke`).

Running with `[tls]`? Sweep the same two places again, because **the private key's rule is
READ, not write**: a grant that only reads the key still hands over the ability to complete
nono's handshake and *be* this daemon, with nothing in this daemon's audit log to show for
it. `test("read")` matches `readwrite` as well, which is the point.

```bash
# 3. The read column of the resolved manifest.
nono profile show <profile> --format manifest \
  | jq -r '.filesystem.grants[] | select(.access | test("read")) | "\(.access)\t\(.path)"'

# 4. And the per-command read grants, which the resolved manifest again omits.
jq -r '.command_policies.commands // {} | to_entries[] as $c
       | $c.value.from // {} | to_entries[]
       | "\($c.key) from \(.key): fs_read=\(.value.sandbox.fs_read // [])"
         + " fs_read_file=\(.value.sandbox.fs_read_file // [])"' <profile>
```

Then check that your `[tls]` `key` is not one of *those* paths or underneath one.
`just smoke-tls` runs this sweep as an assertion against the profile it generates, for the
same reason `just smoke` runs the write one — that recipe adds a read grant of its own, so
a check that only swept writes would have passed it in silence.

Two traps worth knowing: on macOS the **default** profile groups grant write to `/tmp`,
`/private/tmp`, `$TMPDIR` and `/var/folders`, so a policy directory under any temp path is
agent-writable no matter how absolute it looks; and a grant on a parent directory is a
grant on everything below it.

### What the built-in checks actually buy

`serve` resolves its configured state paths once at startup, checks them before it loads
anything, and re-checks the policy directory on every hot reload. All of it is worth
having and none of it is the control above — do not read them as one:

- **Refusal on a group- or world-writable policy directory or policy file** (naming the
  path, the mode and `chmod go-w`). This defends against **other local users** — a shared
  group, a service account, anyone under `o+w` — which is a real but *weaker* threat than
  the sandboxed agent. It does nothing about the agent, which runs as the same uid and has
  owner-write by construction. (A user-private group counts as group-writable: the daemon
  cannot tell a private group from a shared one, so `chmod go-w` is the answer either way.)
  The refusal also says to **review the contents before tightening**: `chmod` does not
  undo content added or modified while the path was writable by others.
- **Refusal on a loosely-writable non-sticky *ancestor* of the policy directory or the
  audit log.** Write access to a parent is the power to rename the directory out from
  under the daemon and substitute another, so the mode of the directory itself never
  mattered. The sticky bit exempts an ancestor — it stops other users renaming or
  unlinking entries they do not own, so a `/tmp`-style `1777` chain is not refused — but
  it never exempts the policy directory itself, where the attack is *creating* a new
  `*.cedar` file and sticky does not restrict creation. Same threat model as above:
  other local users, not the agent.
- **Refusal on any state-path component owned by neither the daemon's user nor root.**
  Modes answer who may write through the permission system; ownership answers who may
  *change* the answer — a component another local user owns passes every mode test while
  that user keeps the power to loosen, rename or rewrite it, and the sticky bit stops
  renames of entries you do not own but not *pre-creating* a then-missing component (a
  policy directory under a `/tmp`-style ancestor, an audit log before its first record)
  and owning it. So the policy directory, every loadable policy file, every existing
  ancestor of both state paths, and the audit log file once it exists must be owned by
  the daemon's effective user or by root — root deliberately, because a root-installed
  pack this daemon cannot write is *stronger* than a user-owned one, system ancestors
  (`/`, `/Users`) are root-owned everywhere, and owner-or-root is the rule OpenSSH's
  `StrictModes` applies to `~/.ssh`. Ownership closes pre-creation, not in-place content
  history: a file this user owns whose content changed while its mode was loose is
  adopted once the mode is repaired, which is why the remedy above says review first.
  And it is still about other local users only — the sandboxed agent runs as the same
  uid and *is* the owner already.
- **The configured paths are resolved once, at startup, before any check.** The chain
  the checks walk and the chain the loader, the watcher and the audit log use are the
  same object, so a symlink on the configured path cannot be repointed after startup to
  redirect a reload to a tree the checks never saw; a symlink already pointing into
  another local user's tree at startup is caught by the ownership refusal on the
  resolved components. One residual, named rather than hidden: whoever can write a
  *lexical* component's holding directory can still, before startup, point the link at a
  stale tree this daemon's user genuinely owns — every resolved-chain check then passes,
  because the tree really is ours. That takes an unusual configured path (the shipped
  home-anchored defaults have no foreign-writable lexical components) and a useful stale
  tree to exist; the complete answer is the profile-derived check and policy signing on
  the backlog. Resolving paths defends the *check's* integrity against other local
  users — the sandboxed agent needs no symlink tricks against a path its profile already
  grants.
- **The same refusals re-run on every hot reload**, before a freshly read policy set can
  replace the active one. A policy directory that becomes loosely writable *while the
  daemon runs* is therefore not adopted silently: the last-known-good set keeps
  deciding, the refusal is logged at ERROR naming the path and mode, and repairing the
  mode plus one edit recovers without a restart. Two honest limits: the re-check runs
  just before the files are read, so a loosening inside that window is only caught at
  the next event; and a mode change alone does not wake the watcher — it is caught when
  the next policy-directory event fires.
- **A loud `SECURITY:` warning when `policy_dir` or `audit_log` resolves inside the current
  working directory** — the common case of "the tree the agent is working in", and what
  makes the dev config unmistakable. It is a **heuristic proxy, wrong in both directions**:
  it cannot read your profile, so it *misses* an absolute `policy_dir` that happens to sit
  inside a granted tree (the `$TMPDIR` case above), and it *fires* on a plain development
  run where no agent exists at all. The warning is not a substitute for the `jq` check.

The audit log's own *mode* is tightened to `0600` on open rather than being a refusal,
because a trail the daemon cannot keep private is still better recorded than not
recorded — but an audit log *owned by another user* refuses like any other component:
its owner could rewrite the record no matter what mode the open sets, and mode bits
were never a defence against the agent anyway (same uid, same rules as everything
above).

## Security posture

The webhook is **unauthenticated in both directions**. nono sends no credential, so
the PDP cannot authenticate the caller; over plaintext the PDP presents no credential
either, so nono cannot authenticate the decider, and any local process that binds
`127.0.0.1:8181` before the daemon does can answer `allow` to everything. Two
consequences:

- A non-loopback `bind` is a hard config error, not a warning. Being unreachable from
  other hosts is the only access control this daemon has by default.
- **https on loopback with a locally-trusted certificate** closes the outbound half,
  and ships: a port squatter without the key fails TLS, which nono treats as a
  transport error and therefore blocks. It is opt-in — see [Serving https on
  loopback](https.md), and read [what TLS does not
  buy](https.md#what-tls-does-not-buy) before relying on it. The inbound half — verifying
  that the caller really is nono — is still the upstream ask: bearer-token or
  Unix-socket support in the webhook backend config.

Over plaintext, treat the port as part of the trusted local surface. Either way the
audit log is the record of what was actually decided — `matched` names the policy, so a
suspicious allow is traceable. That role is why the log is kept `0600`, why the daemon
notices a rotation instead of writing into a detached inode, and why its path belongs
outside every write grant in your profile (see
[Keep the policy directory out of the sandbox](#keep-the-policy-directory-out-of-the-sandbox)).

There is also a limit that no configuration here reaches: **the daemon can only decide on
the arguments it is given, and nono does not guarantee that it is given all of them.** A
`forbid` that names an argument stops mistakes, not an agent that works to get past it (see
[Writing policies](writing-policies.md), point 1, and U01 in the
[audit register](../audits/README.md)). Read that register before concluding the pack
denies everything it names.

### What the header checks do and do not buy

The decide endpoint refuses requests whose shape proves they did not come from nono —
no JSON content-type is `415`, an `Origin` header is `403` (see
[Endpoints](operating.md#endpoints)) — and neither refusal writes an audit line, because a
request nono never made must not be able to put one there.

**But none of this authenticates nono.** The checks close the *remote* case completely:
a page you merely visit cannot reach the endpoint at all, because the content-type it
would need forces a CORS preflight this service fails. What remains is the local case,
and it remains fully open: a process running as your user presents
`Content-Type: application/json`, omits `Origin`, sets `User-Agent` to
`nono-cli/0.81.0`, and can therefore still forge an audit record that is
indistinguishable from a real one. The recorded `User-Agent` is evidence, **not
verification** — read it as "what was presented", never as "who this was".

That residual is inherent while the webhook carries no credential: nono 0.69.0's
webhook config has no field for a token or for custom headers, so a shared secret is
not merely unimplemented, it is impossible from this side. Closing it needs an upstream
change — a bearer token, or a unix socket where peer credentials can be read (macOS
exposes no peer uid for TCP loopback). nono 0.81.0 adds a signed contract
(`auth: "platform"`: enrolled clients only, `X-Nono-*` signature headers). This daemon
does not speak it, and whether it could close this residual is not yet assessed. Note
also what is *not* here and why: there is
no rate limit, because nono maps any non-2xx to `Denied`, so a limit would convert
"someone can pollute the log" into "someone can deny your agent's legitimate work",
which is the worse failure for a fail-closed daemon.
