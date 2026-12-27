# Serving https on loopback

Optional, off by default, and the only thing that makes a port squatter's answer
useless to nono: nono's webhook client verifies the server certificate against the
**platform** trust store, so a process that cannot read the private key cannot be
believed, even when it wins the race for the port. What this does **not** buy is
[further down](#what-tls-does-not-buy) and deserves more of your attention than what
it does.

```bash
brew install mkcert && mkcert -install   # once per machine; the second needs an admin password
just mint-cert                           # ~/.config/nono-cedar-pdp/tls/{cert,key}.pem
```

Then the block in `nono-cedar-pdp.toml`:

```toml
[tls]                                             # absent ⇒ plaintext, exactly as before
cert = "~/.config/nono-cedar-pdp/tls/cert.pem"    # the leaf, plus any intermediates
key  = "~/.config/nono-cedar-pdp/tls/key.pem"     # 0600, and outside every read grant
```

and the scheme in the nono profile's approval backend:

```json
"url": "https://127.0.0.1:8181/v1/approve"
```

Both keys are required together: a `[tls]` naming only one of them is a load error,
not a partial application. And everything that can go wrong with the pair is a
**refusal to start**, never a quiet fall back to plaintext — unreadable, unparseable
or mismatched files, a key other local users can read, or a certificate the platform
verifier does not accept for the address in `bind`. An operator who believes the
transport is authenticated when it is not is worse off than one who never configured
it, because the belief is what the deployment was built on.

That last check runs **before the listener binds**, through the same crate nono's
client uses. So "will nono accept this certificate?" is answered at startup by the
code that decides it rather than by a runbook, and a daemon nobody could believe
never accepts a connection at all. It also catches what no minting procedure can: an
expired leaf, a CA removed from the trust store since, a `bind` moved to an address
the certificate does not cover.

## The URL names the literal address, never `localhost`

`https://127.0.0.1:8181/v1/approve` for the default `bind`. The minted certificate
covers `localhost`, `127.0.0.1` and `::1` together, so the hostname *works* — which
is exactly why this has to be said out loud.

On macOS `localhost` resolves `::1` before `127.0.0.1`. A daemon bound to
`127.0.0.1:8181` and a squatter bound to `[::1]:8181` therefore both start cleanly,
neither logs anything unusual, and every `https://localhost:8181` request reaches
the squatter. TLS still saves the outcome — the squatter has no key, so nono's
handshake fails and the command is blocked — but a URL whose listener is picked by
resolver order makes "which process am I talking to" unanswerable from the
configuration, which is a poor property in the one artifact whose whole purpose is
knowing who answered.

The daemon cannot enforce this; it never sees nono's URL. What it can do is refuse
to serve a certificate that does not cover the address it binds, and it does.

## Why `mkcert -install`, and why a certificate in a keychain is not the same thing

`mkcert -install` puts a local CA into the system trust store as a **user-added
trust anchor**. That status is what makes locally-minted certificates work at all: a
chain to a user-added anchor is exempt from the Certificate Transparency requirement
macOS applies to publicly-issued certificates, and from the 398-day validity cap
(the minted leaf runs about 27 months). A self-signed leaf dropped into a keychain
**is not a substitute** — it is not an anchor, so the CT policy still applies and
the verifier still refuses it. That is also why this daemon never generates a
certificate on first run: it would start happily and then fail every approval closed
for a reason nobody could see.

**Do not check any of this with `security verify-cert`.** Measured 2026-07-26: it
reports a Certificate Transparency failure for an mkcert leaf *with the mkcert CA
installed in the System keychain*, and reports the identical error for a name the
certificate does not carry at all — so it never reaches name matching, and answers
uniformly wrong in a way that reads as authoritative. The CLI applies a CT policy
the library path does not. The daemon's own startup self-test is the check.

## Without mkcert: an `openssl` fallback

The same shape with more steps — a local CA, a leaf signed by it, and the CA
installed as an anchor. A bare self-signed leaf is not a shortcut, for the reason
just above.

The minting half is one subshell, so `set -e` and the refusal inside it cannot take
your own shell down with them. The two directories are set outside it and exported,
because the `add-trusted-cert` step after the block is a separate command that has to
name the same `$CA_DIR` — and they are two *different* directories on purpose, for the
reason under the block.

```bash
export TLS_DIR="${TLS_DIR:-$HOME/.config/nono-cedar-pdp/tls}"   # what [tls] names
export CA_DIR="${CA_DIR:-$HOME/.config/nono-cedar-pdp/ca}"      # the CA, kept apart
(
set -euo pipefail

# 0. Never overwrite, for the reason `just mint-cert` gives: the daemon may be
#    serving the old pair right now, your own CA may have signed it, and the key
#    file is the only copy of the key. Replacing one silently reads as success and
#    takes the listener down at the next restart.
for f in "$TLS_DIR/cert.pem" "$TLS_DIR/key.pem" "$CA_DIR/ca-key.pem"; do
  if [ -e "$f" ]; then
    echo "$f already exists; move it aside first — this block never overwrites" >&2
    exit 1
  fi
done
mkdir -p "$TLS_DIR" "$CA_DIR" && chmod 700 "$TLS_DIR" "$CA_DIR"

# 1. The local CA, in its OWN directory. This is what gets installed, and what a
#    bare leaf can never be.
openssl req -x509 -newkey rsa:4096 -days 3650 -nodes -sha256 \
  -keyout "$CA_DIR/ca-key.pem" -out "$CA_DIR/ca.pem" \
  -subj "/CN=nono-cedar-pdp local CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

# 2. The leaf. Neither of these failures shows up until the daemon's next startup,
#    after the admin-password step below. An address missing from the SANs is
#    refused for that address (NotValidForName). An EKU naming anything but
#    serverAuth is refused outright — measured; an EKU extension left out
#    altogether is merely unrestricted, so this line is what stops a leaf minted
#    for some other purpose from being reused here.
#
#    The CSR and the serial file are written next to the CA, not next to the
#    daemon: $TLS_DIR ends up holding cert.pem and key.pem and nothing else.
openssl req -newkey rsa:2048 -nodes \
  -keyout "$TLS_DIR/key.pem" -out "$CA_DIR/leaf.csr" \
  -subj "/CN=nono-cedar-pdp"
openssl x509 -req -in "$CA_DIR/leaf.csr" \
  -CA "$CA_DIR/ca.pem" -CAkey "$CA_DIR/ca-key.pem" -CAcreateserial \
  -days 825 -sha256 -out "$TLS_DIR/cert.pem" -extfile <(printf '%s\n' \
    "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1" \
    "extendedKeyUsage=serverAuth" \
    "basicConstraints=critical,CA:FALSE")

chmod 600 "$TLS_DIR/key.pem" "$CA_DIR/ca-key.pem"
chmod 644 "$TLS_DIR/cert.pem" "$CA_DIR/ca.pem"
)
```

Then the step that needs an administrator — the one `mkcert -install` does for you:

```bash
sudo security add-trusted-cert -d -r trustRoot \
  -k /Library/Keychains/System.keychain "$CA_DIR/ca.pem"
```

`cert.pem` and `key.pem` are what the `[tls]` block names, and they are the only two
files in `$TLS_DIR`. `ca-key.pem` signs future leaves and belongs nowhere near the
daemon — anyone holding it can mint a certificate this machine trusts for any name at
all — which is why it goes in `$CA_DIR`: a profile that grants **read** on the tree
the daemon's key sits in would otherwise hand over that too, and a CA key is a
strictly wider bypass than one serving key ([A04](../audits/README.md)).

## What TLS does not buy

Written in the voice of the [accepted-risk register](../audits/README.md), and for its
reason: a control that gets remembered by its headline is a control whose
preconditions get dropped.

- **Nothing against same-uid code that can read the private key.** Such a process
  completes a valid handshake and *is* this daemon, perfectly. Seatbelt and Landlock
  are path-based and do not change uid, so the sandboxed agent runs as the same user
  we do; what keeps the key away from it is the key's **location** relative to the
  read grants in your profile — the identical argument to the one for the policy
  directory, failing in the identical way if a profile grants read on the tree the
  key sits in. The key's mode, ownership and ancestor refusals defend against
  **other local users** only, like every other permission check here.
- **Nothing about nono's identity.** The webhook is unauthenticated in *both*
  directions and this closes one of them. nono still presents no credential, so a
  local process can still POST a decision request and forge an audit record here —
  see [what the header checks do and do not
  buy](security.md#what-the-header-checks-do-and-do-not-buy). That direction needs an upstream
  change.
- **Not availability — that is traded away on purpose.** A squatter that takes the
  port first still denies service: this daemon fails to bind and exits loudly, or
  nono's handshake fails and every intercepted action is blocked. A fail-closed
  daemon prefers an outage to a silent bypass, which makes that the right direction,
  but it is a real cost rather than a free win.
- **No record of its own when a squatter is caught.** nono sees a *transport* error
  — `Sandbox initialization failed: approval webhook 'cedar' failed: …`, and the
  command exits 126 — not a denial carrying one of our reasons, because we were
  never asked. Nothing lands in this daemon's audit log either. Both outcomes are
  closed; they simply read differently, and whoever reads nono's audit after a squat
  will find a sandbox error rather than a policy decision.

`just smoke-tls` is the end-to-end proof of the paragraph above: it holds the port
with a certificate whose key it does not have, runs a real intercepted command under
`nono run`, and asserts the command was blocked by the transport path rather than by
a policy. It **skips loudly** when no local CA is installed, because a skip that
reads like a pass has stopped being a verification.
