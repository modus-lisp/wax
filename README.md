# wax

A signer: one BIP-39 seed, a key per role, and nothing signed without a policy.

wax holds a seed as a secret and derives role keys from it on hardened BIP-32 paths: your npub, a machine key, a payments key. It signs Nostr events for callers that a role allows, under that role's policy. It's deliberately small, with no network client and no parser for anything it didn't define, so the code that holds your seed stays auditable.

## Roles and policy

```lisp
(let ((keep (wax:open-keep mnemonic)))
  (wax:define-role keep "nostr" "m/44'/1237'/0'/0/0" :policy :approve :callers '("uid:1000"))
  (wax:define-role keep "witness" "m/44'/1237'/1'/0/0" :policy :auto :callers (list witness-pubkey))
  ...)
```

Each role has a policy:
- **`:deny`** signs nothing (the default).
- **`:approve`** puts every request to `*approve-fn*`, which is a human or a button on a board. Without one, requests are denied.
- **`:auto`** signs for an allowed caller without asking.

A role must name its callers. A caller is either a transport identity (`uid:1000` from a kernel-attested Unix socket) or a pubkey proven by a request envelope.

Private keys are derived per request and wiped after use; only public keys are cached.

## Requests

`handle-request` takes one JSON request and returns one response. There's no I/O in the core. The methods follow NIP-46's names: `ping`, `list_roles`, `get_public_key`, `sign_event`.

On a transport that authenticates nothing (TCP, a relay), each request carries an **envelope**: a kind-27235 event signed by the caller's key. It binds:
- the method;
- the request id;
- the SHA-256 of the exact params;
- the signer it's addressed to;
- a sequence number.

There's no clock. `created_at` is ignored; instead each caller's sequence number must exceed the last one accepted from that caller, so an envelope is good once and old ones can't be replayed. The only state is one integer per known caller, and `(make-sequence-store path)` keeps it across restarts. Seeing an envelope on the wire gives an attacker nothing to reuse.

## Secrets

The seed and every derived key live in natrium's **gossamer** memory, which the collector never moves, so a collection leaves no stale copies. All arithmetic on them runs on fixed buffers too: PBKDF2, BIP-32 tweaks, BIP-340 signing.
- **SBCL:** static vectors. `lock-process-memory` adds mlockall.
- **modus (hosted):** gossamer's arena, which is locked, undumpable, and wiped on fork.

## Use

wax is a library; it has no command of its own.

```lisp
(asdf:load-system :wax)
```

Depends on natrium, secp256k1-fast and json-simple. Sibling checkouts beside this one,
as in the workspace or CI, are found by `bin/test`.

## Tests

```sh
bin/test    # BIP-39 / BIP-32 / NIP-06 vectors, heap-residue check; offline, a few seconds
```

`bin/test` is a Lisp file that runs on `$LISP` (default `sbcl`): `LISP=modus bin/test`.
In a running image, `(asdf:test-system :wax)` is the same suite.

## License

MIT
