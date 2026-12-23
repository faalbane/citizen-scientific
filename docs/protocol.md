# Protocol

Enough detail to write another harness, hub or verifier. The Python code is the reference; where this page and the code
disagree, that is a bug in one of them.

## Encoding

**Digests** are written `sha256:` followed by 64 lowercase hex digits.

**Canonical JSON** is the subset of [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) without floating-point numbers: objects
with ASCII keys sorted by byte value, arrays, strings, integers up to ±(2^53 - 1), booleans and null, in UTF-8 without
whitespace. Readers reject duplicate keys, floating-point numbers and nesting deeper than 64 levels. Every field of an object is
always present; a missing value is `null`.

**Structured objects** are hashed and signed with a prefix that says what they are:

```
"csci:" kind ":v1" LF canonical-json
```

`kind` is one of `unit`, `core`, `seed`, `outcome`, `policy`, `manifest`, `submission`, `attestation`, `receipt`, `retracted`,
`request`, `response`. Plain files are hashed as they are.

**Identities** are Ed25519 public keys, written `ed25519:` followed by 64 lowercase hex digits. The seven encodings of points of
small order are refused. Signatures are base64.

## Work

A **unit** is `{runtime, kernel, args, env, files, limits: {fuel, memory_bytes, output_bytes}}`, with `files` mapping paths such as
`in/part.txt` to digests. Its *key* is the digest of kind `unit`. Its *core key* leaves out `fuel` and `output_bytes`. A success
is also the result of a unit with the same core key and other limits, if it would certainly have been the same: `output_bytes` is
not lower, and `fuel` is not lower either, or is known to be more than what was used.

An **outcome** is `{status, reason, exit_code, fuel, outputs}`; see [the runtime](runtime.md#outcomes).

A **policy** is `{mode: "quorum", quorum}` or `{mode: "certificate", checker: {kernel, args, limits}, outputs}`.

Under a certificate policy, outcomes are reported in reduced form: fuel 0, and only the outputs the policy names. The checker is a
unit with the task's runtime and files, plus every named output under `claim/`, and the environment variable `CSCI_CHALLENGE`
set to 64 random hex digits by whoever runs it. It accepts by succeeding.

A **manifest** is `{schema: "csci/manifest/v1", runtime, name, title, description, url, contact, license, kernels, nodes}`. A node is
`{id, kernel, args, env, files, limits, policy}`, where each file is `{blob: digest}` or `{node, output}`. A node becomes a unit once
the outcomes of all nodes it refers to are known.

## Evidence

An **attestation** is `{hub, worker, unit, policy, outcome, log: {size, root}}`: the identities, the three digests, and the hub's log
as the volunteer last verified it. The volunteer computes every digest from what it fetched and ran. A **vote** is
`{attestation, signature}`.

The hub's **log** is a Merkle tree as in [RFC 6962](https://www.rfc-editor.org/rfc/rfc6962), over the prefixed form (kind
`receipt`) of these entries:

| `kind` | other fields |
|---|---|
| `run` | `run`, `submission: {hub, manifest}`, `submitter`, `signature`, `submitted_at` |
| `accept` | `unit`, `policy`, `outcome`, `votes`, `dissent`, `claims: {method, audited, accepted_at}` |
| `audit` | `index` of an acceptance the hub executed again with the same outcome, `audited_at` |
| `retract` | `index` of an acceptance that was wrong, `outcome` the hub got, `reason`, `retracted_at` |

`claims` is what only the hub says. It is no evidence.

A **checkpoint** is a signed note in the format of the [C2SP](https://c2sp.org/tlog-checkpoint) transparency log ecosystem. The
origin is the hub's identity, and one extension line commits to the retractions:

```
ed25519:4f0c…
1523
CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=
csci-retracted sha256:52159c09…

— ed25519:4f0c… Az3grlgt…
```

The digest there is of kind `retracted` over the ascending list of the indexes of all retracted entries.

## HTTP

Paths start with `/v1/` and consist of segments of letters, digits, `:`, `_` and `-`. There are no query strings. Bodies are JSON
except where noted.

**Requests** that need an identity carry

| Header | |
|---|---|
| `Csci-Identity` | the caller |
| `Csci-Timestamp` | Unix time in seconds, at most 300 off the hub's clock (`time` in `GET /v1/hub`) |
| `Csci-Nonce` | 32 random hex digits, never used before |
| `Csci-Body-Sha256` | hex digest of the body |
| `Csci-Signature` | over kind `request`: `{hub, method, path, body_sha256, timestamp, nonce}` |

**Answers** to any request with a `Csci-Nonce` carry `Csci-Hub-Signature`, over kind `response`: `{hub, method, path, nonce,
identity, status, body_sha256}`. `identity` is the request's `Csci-Identity`, or empty. The nonce alone would not do: somebody in
between could put it on a question of their own and pass on the hub's genuine answer to that. A client that has pinned a hub's
key treats everything else as a network failure. In particular, only a signed refusal (403, 404 or 410) ends a task. Files are the
exception: their digest is their name.

A signed 401, 408, 429 or 5xx is not a refusal. The caller signs the request again, after setting its clock by `GET /v1/hub` in the
case of 401, or tries again later.

Errors are `{"error": "…"}` with a suitable status.

### For volunteers (signed)

| | |
|---|---|
| `POST /v1/workers` | register: `{name, platform}` |
| `POST /v1/leases` | ask for work: `{slots, memory_bytes, runtime}`. Answer: `{leases: [{lease, unit, policy}], retry_after, waiting, drained}` |
| `POST /v1/leases/{lease}/heartbeat` | every `heartbeat_seconds`. 410 means stop. An expired lease comes back to life |
| `PUT /v1/leases/{lease}/outputs/{digest}` | upload an output (the file itself) |
| `POST /v1/leases/{lease}/result` | `{vote, outcome}`, after the uploads. Repeating it is harmless |
| `POST /v1/leases/{lease}/release` | give the task back: `{reason, detail}` |

### For scientists (signed, by keys the operator allowed)

| | |
|---|---|
| `PUT /v1/blobs/{digest}` | upload a kernel or input file. Files that are already public need not be uploaded |
| `POST /v1/runs` | `{manifest, signature}`; the signature is over kind `submission`: `{hub, manifest}` |
| `POST /v1/runs/{run}/cancel` | |

### For everybody

| | |
|---|---|
| `GET /v1/hub` | `{hub, name, version, runtime, time, registration, heartbeat_seconds, max_fuel, max_memory_bytes}` |
| `GET /v1/stats`, `/v1/runs` | what the hub is doing |
| `GET /v1/runs/{run}` | one computation. `progress` has a letter for every task in topological order: `w` waiting, `p` in progress, `c` being checked by the hub, `d` done, `f` failed, `s` skipped, `x` cancelled |
| `GET /v1/runs/{run}/nodes/{offset}` | up to 500 tasks from there on; `next` is where to go on, or `null` |
| `GET /v1/runs/{run}/contributors` | who computed its accepted results |
| `GET /v1/workers`, `/v1/workers/{id}` | volunteers |
| `GET /v1/blobs/{digest}` | a file. Outputs that are not yet accepted do not exist here |
| `GET /v1/log/checkpoint` | the current checkpoint (text) |
| `GET /v1/log/entries/{index}` | one entry |
| `GET /v1/log/leaves/{size}` | the hashes of the first `size` entries, 32 bytes each |
| `GET /v1/log/retracted/{size}` | indexes retracted by the first `size` entries |
| `GET /v1/log/inclusion/{index}/{size}`, `/v1/log/consistency/{first}/{second}` | proofs, as base64 hashes |
| `GET /healthz` | 200 or 503 |

## What a harness must do

1. Pin the hub's identity on first contact and refuse a different one later.
2. Check that it computes correctly, with the reference kernel, before asking for work.
3. Compute the unit's key, the policy's digest and the outcome's digest itself. Never sign a value the hub supplied.
4. Accept a checkpoint only with a consistency proof from the last one it accepted, keep both if there is none, and stop.
5. Never report a host error as an outcome.

## Bundles

A bundle is a zip archive of `bundle.json` (`{schema: "csci/bundle/v1", hub, run, nodes: {id: index}, retracted}`), `manifest.json`,
`checkpoint`, `leaves`, `entries/{index}.json` and `blobs/{hex digest}`. Whoever is told that a bundle is fine believes everything
they find in it, so it must not hold anything that was not checked, and no program may find something else in it than the verifier
did. Hence: only the entries and blobs that the computation needs; every member a regular file, stored or deflated; one directly
after the other from the first byte on, without comments, extra fields (but for the offsets of files beyond 2 GiB) or other data
in between, before or after.

A verifier refuses anything else, and checks in this order:

1. the checkpoint's signature, and that the leaves give its root;
2. the list of retractions;
3. that every entry is in the tree;
4. that the submission is signed and names this manifest;
5. every node, derived again from its checked predecessors: its receipt is for this work or for a success that certainly would
   have been the same under this node's limits, it was verified under the scientist's policy, and it is not retracted;
6. all votes, for and against: signatures, distinct voters, and their views of the log, which must be older than the receipt;
7. that exactly the needed files are there, each with the digest it is named after.

Then it runs all checkers and as many tasks as it is told to. Before it says that something is wrong, it must have got the same
contradicting result twice and have passed its own self-test.
