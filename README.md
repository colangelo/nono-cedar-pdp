<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/nono-cedar-pdp-header-dark.svg">
    <img src="assets/nono-cedar-pdp-header-light.svg" height="96" alt="nono-cedar-pdp">
  </picture>
</p>

<p align="center">
  Write the approval rules for your sandboxed AI agents as <a href="https://www.cedarpolicy.com/">Cedar</a> policies,
  and let <a href="https://nono.sh">nono</a> enforce them.
</p>

nono runs an agent in a kernel sandbox (Seatbelt on macOS, Landlock on Linux). For the commands and API calls you mark for
approval, it asks a webhook: *may this run?* nono-cedar-pdp is that webhook, a small local daemon. It answers from the
policy files in a directory and writes every decision to a log. It works with nono as released: no fork, no patch.

<p align="center">
  <img src="assets/demo.png" alt="Two commands under nono run: git status is allowed, git push --force is blocked by the policy 10-git:no-history-rewrites, and the decision log shows both" width="850">
</p>

- **It fails closed.** A malformed request, an unknown request type, an evaluation error, no matching policy: all are a deny.
- **A deny says why.** The reason names the policy file and the rule, in nono's output and in the log.
- **Policies are checked before they count.** They are validated against a schema when they load. An edit is picked up at once;
  a broken edit leaves the last good set in place.
- **The log is evidence.** One JSON line per decision, and one per policy set with its hash.

## Install

You need [nono](https://github.com/nolabs-ai/nono) (`brew install nono`, then `nono setup`), Rust 1.89 or newer, and
optionally [just](https://github.com/casey/just).

```bash
git clone https://github.com/colangelo/nono-cedar-pdp
cd nono-cedar-pdp
cargo install --path . --locked

just install-policies    # the starter policies
cp nono-cedar-pdp.toml ~/.config/nono-cedar-pdp/
```

Without `just`:

```bash
mkdir -p ~/.config/nono-cedar-pdp/policies
cp policies/*.cedar ~/.config/nono-cedar-pdp/policies/
cp nono-cedar-pdp.toml ~/.config/nono-cedar-pdp/
chmod -R go-w ~/.config/nono-cedar-pdp
```

The daemon does not start when another user of the machine could change its policies. If it names a folder that others can
write to, often `~/.config` on Linux, run `chmod go-w` on that folder.

## Try it

Start the daemon:

```bash
# load and check the policies
nono-cedar-pdp validate --config ~/.config/nono-cedar-pdp/nono-cedar-pdp.toml
# listen on 127.0.0.1:8181
nono-cedar-pdp serve --config ~/.config/nono-cedar-pdp/nono-cedar-pdp.toml
```

In another terminal, from the cloned folder, run two commands under the example profile:

```bash
# allowed
nono run --allow-cwd --profile examples/cedar-pdp-smoke.json -- git status
# denied, exit code 126
nono run --allow-cwd --profile examples/cedar-pdp-smoke.json -- git push --force
```

The example profile is made for Homebrew's `git` on a Mac. Elsewhere, change its `fs_read` paths: `nono run` prints what it
denied. To use the daemon with your own profile, copy the `command_policies` block; [Operating the
daemon](docs/guide/operating.md#wiring-nono-to-it) explains it.

## Write a policy

```cedar
@id("docker-ps")
permit (
  principal in Nono::Agent::"claude-code",
  action == Nono::Action::"launchCommand",
  resource
) when {
  resource.command == "docker" &&
  (resource.argv_tail == "ps" || resource.argv_tail like "ps *")
};
```

Read [Writing policies](docs/guide/writing-policies.md) first. Some rules that look right approve too much, or never fire.

## Before you rely on it

1. **Keep the policy directory and the log where the agent cannot write.** The agent runs as your user, so file permissions do
   not stop it; only the grants in your nono profile do. The defaults are under your home folder for this reason. [How to check
   your profile](docs/guide/security.md#checking-your-own-profile-against-that-rule).
2. **Another program on your machine can answer in the daemon's place** if it takes the port first. [https on
   loopback](docs/guide/https.md) closes that; it is off by default.
3. **A `forbid` on an argument is a guard rail, not a wall.** The sandbox is the wall.

## Roll it out in steps

Set `approval_defaults.backend` in the nono profile:

| Posture | Backend | Behaviour |
|---|---|---|
| Start here | `cedar-or-ask` | `chain` / `mode: "any"` — Cedar denies, then you get a terminal prompt. Nothing new is blocked; you learn where your policies are wrong. |
| Endgame | `cedar` | Cedar alone decides. Unattended runs work; a policy gap is a hard deny. |
| Paranoid | `cedar-and-ask` | `chain` / `mode: "all"` over `["cedar", "terminal"]` — Cedar **and** a human must allow. |

## Documentation

| Page | What it answers |
|---|---|
| [Operating the daemon](docs/guide/operating.md) | configuration, endpoints, the log, the nono profile, the exact webhook contract |
| [Writing policies](docs/guide/writing-policies.md) | what the schema offers, and the mistakes to avoid |
| [Security model](docs/guide/security.md) | what is protected, from whom, and what is not |
| [https on loopback](docs/guide/https.md) | certificates, and what TLS does not buy |
| [Audit register](docs/audits/README.md) | what reviews found, what was fixed, what was accepted and why |
| [Design](docs/superpowers/specs/2026-07-25-nono-cedar-pdp-design.md) · [ADR-001](docs/adr/ADR-001-rust-and-cedar-crate.md) | why it is built this way |

## Status

Young, version 0.1. The webhook contract is tested against nono 0.81.0, and the run in the picture is nono 0.84.0. It runs
every day on a Mac; on Linux it is not tested yet. nono sends commands and API calls to a webhook, but not file access: that stays
between nono and you.

## Development

```bash
just test     # the test suite
just lint     # clippy, warnings are errors
just smoke    # a real `nono run`, decided by the daemon; needs nono, jq and a free port 8181
just --list   # everything else
```

## Credits and licence

[nono](https://github.com/nolabs-ai/nono) does the sandboxing, and [Cedar](https://github.com/cedar-policy/cedar) evaluates
the policies. This is an independent project, not part of either. Licensed under [Apache-2.0](LICENSE).
