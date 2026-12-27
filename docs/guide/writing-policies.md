# Writing policies

The schema is [`nono.cedarschema`](../../nono.cedarschema) — the load-bearing design
artifact, embedded in the binary. Six of its shapes are deliberate constraints, not
oversights.

1. **`args` is a `Set<String>`, so positional matching is unexpressible.** Cedar sets
   have no index access, so a policy physically cannot say "the second argument is
   `push`" — which is the intended shape, because argument positions are not reliable
   here. Test flag presence instead: `resource.args.contains("--force")`.

   **A `forbid` that names an argument is not a security boundary.** nono does not
   guarantee that an approval request shows every argument, and a rule cannot match one
   it cannot see: in a `forbid` that is fail-open. Use such rules against mistakes and
   ordinary misuse. The boundary against an agent that works to get past them is nono's
   sandbox, so grant an approved command only the files and network you would accept it
   using with *any* arguments. Recorded as U01 in the
   [audit register](../audits/README.md).
2. **There is no whole-argv attribute — anchor on `argv_tail`.** `args[0]` is a per-run
   shim path, so a pattern anchored over the whole argv (`like "git commit *"`) can
   never match a real payload: fail-safe in a `permit`, **fail-open in a `forbid`**.
   Rather than warn about that, the schema does not offer the attribute at all — a
   policy that reads `resource.argv` **fails strict validation and will not load**.
   Anchor on `resource.argv_tail` (`args[1..]`, space-joined, `""` when there is no
   tail), which is exactly the slice nono's own matcher uses (`argv.iter().skip(1)`).
   For the same reason, `resource.args.contains("git")` — or any path literal — never
   matches the program: use `resource.command`. The loader warns when an `args`
   membership literal contains a `/`.
3. **Set membership cannot express POSITION — pin a subcommand with an anchored
   `argv_tail` test.** `resource.args.contains("status")` is true of
   `git -c core.fsmonitor=<cmd> status`, and git *runs* `<cmd>`: a "read-only git"
   permit written that way approves arbitrary code execution (this was the shipped
   pack's bug, fixed in [`policies/10-git.cedar`](../../policies/10-git.cedar)). Because
   `argv_tail` drops `args[0]`, its first token **is** the subcommand, so write
   `resource.argv_tail == "status" || resource.argv_tail like "status *"`. That also
   denies `git -c … status` — correct for a permit: a pattern that cannot prove the
   subcommand is first must not approve. Pair it with a `forbid` on the flags that
   execute code (`-c`, `--config-env`, `--exec-path`, `--upload-pack`,
   `--receive-pack`), so a later permit written with `contains` cannot resurrect the
   hole.
4. **UNANCHORED `argv_tail` globs are forbid-only.** Removing the whole-argv join
   fixed *anchoring*; it did not fix *flattening*, which is inherent to any joined
   string. A glob that begins with a wildcard over-matches: `git commit -m "do not
   --force this"` satisfies `resource.argv_tail like "*--force*"`, and no joined
   string can distinguish `["push --force"]` from `["push", "--force"]`. Over-matching
   is fail-safe in a `forbid` and unsound in a `permit`, so the loader **warns about a
   `permit` whose `argv_tail` test does not pin a whole token**. A pin is `== "status"`,
   a wildcard-free `like`, or a pattern anchored at the start whose literal ends at the
   separating space (`like "status *"`); `like "diff*"` is *not* — it stops mid-token and
   so also approves `git difftool --extcmd=<cmd>`, which executes `<cmd>`. Two hazards,
   then: anchoring is now structurally impossible, flattening is still a rule you have to
   follow.
5. **Endpoint paths arrive raw, and an ambiguous one is denied outright.** nono's proxy
   forwards the request target verbatim — unnormalised, still percent-encoded, query
   string included — so `resource.path like "/repos/*"` used to be satisfied by
   `/repos/../user/keys`, which GitHub-class origins resolve to `/user/keys`. The
   daemon does **not** normalise (that would change what your policy matches and would
   guess at the upstream's rules). Instead a path whose meaning depends on those rules
   is refused **before any policy is consulted**, with a reason naming the ambiguity:
   a `.`/`..` segment at any percent-decode depth (so `%2e%2e`, `%252e%252e` and
   `..;/` are covered), a malformed percent-escape, a decode that yields non-UTF-8
   bytes (overlong encodings can hide a `.`), or encoding nested more than 8 deep.
   Segments are separated by `/` **or `\`** — the WHATWG URL standard folds a backslash
   onto a slash for http(s), so `..\..\` is traversal too. The scan stops at the first
   raw `?` and nowhere else: a `..` inside the *query* is not ambiguous, because
   RFC 3986 defines path normalisation over the path component alone and `?path=../x`
   is an ordinary API parameter. A raw `#` does **not** stop it — an origin-form request
   target carries no fragment, so `/repos/x#/../user/keys` is denied while a plain
   `/issues/issue#5` is not. Unambiguous paths reach policy exactly as nono sent them.
6. **Endpoint requests carry no session identity.** nono's proxy hardcodes
   `session_id: "proxy"` and `child_pid: 0`. Rather than echo whatever the payload
   claims, the daemon *pins* `Nono::Caller::"proxy"` in `Nono::Session::"proxy"`, so a
   crafted payload naming a real session id cannot place the proxy caller inside that
   session's hierarchy and satisfy a session-scoped policy.

A seventh, related limitation: **nono sends a caller *label*, not a caller kind** —
`"session"` for a direct agent launch, otherwise the name of the intercepted command
that chained the launch. A profile that intercepts a command literally named `session`
therefore produces a payload indistinguishable from a direct launch. Disambiguating
needs a distinct field upstream.
