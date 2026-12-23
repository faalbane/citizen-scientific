# Protocol

Enough detail to write another harness, hub or verifier. The Python code is the reference; where this page and the code
disagree, that is a bug in one of them.

## Encoding

**Digests** are written `sha256:` followed by 64 lowercase hex digits.

**Canonical JSON** is the subset of [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) without floating-point numbers: objects
with ASCII keys sorted by byte value, arrays, strings, integers up to ±(2^53 - 1), booleans and null, in UTF-8 without
whitespace. Readers reject duplicate keys, floating-point numbers and nesting deeper than 64 levels. In everything that is hashed
or signed, every field is present, and a missing value is `null`. In a request, fields with a default may be left out.

**Structured objects** are hashed and signed with a prefix that says what they are:

```
"csci:" kind ":v1" LF canonical-json
```

`kind` is one of `unit`, `core`, `seed`, `outcome`, `policy`, `manifest`, `submission`, `attestation`, `receipt`, `retracted`,
`request`, `response`. Plain files are hashed as they are.

**Identities** are Ed25519 public keys, written `ed25519:` followed by 64 lowercase hex digits. Keys for which anybody can make
signatures are refused: the seven values that libsodium's `ge25519_has_small_order` knows, each with either sign bit, hence
fourteen keys.

**Signatures** are standard base64 with padding, 88 characters. Only the canonical spelling is valid: encoding the 64 bytes again
must give the same text. A signature is refused if its first 32 bytes are one of the fourteen values above. Proper signatures never
begin with them, and libraries disagree on those that do. The check is the one without the cofactor, `[S]B = R + [k]A`, as in
OpenSSL, libsodium and Go.

## Work

A **unit** is `{runtime, kernel, args, env, files, limits: {fuel, memory_bytes, output_bytes}}`, with `files` mapping paths such as
`in/part.txt` to digests. Its *key* is the digest of kind `unit`. Its *core key* leaves out `fuel` and `output_bytes`. A success
is also the result of a unit with the same core key and other limits, if it would certainly have been the same: `output_bytes` is
not lower, and `fuel` is not lower either, or is known to be more than what was used.

An **outcome** is `{status, reason, exit_code, fuel, outputs}`; see [the runtime](runtime.md#outcomes).

A **policy** is `{mode: "quorum", quorum}` or `{mode: "certificate", checker: {kernel, args, limits}, outputs}`.

Under a certificate policy, a success is reported in reduced form: fuel 0, and only the outputs the policy names. If one of them
is missing, it is a failure: `{status: "failed", reason: "missing_output", exit_code: null, fuel: 0}` with `stdout` and `stderr` as
its outputs. Every other failure is reported in full, as under a quorum.

The checker is a unit with the policy's kernel, `args` and `limits` and the task's runtime and files, plus every named output
under `claim/`, such as `claim/out/fold.txt` or `claim/stdout`, and the environment variable `CSCI_CHALLENGE` set to 64 random hex
digits by whoever runs it. It accepts by succeeding.

A **manifest** is `{schema: "csci/manifest/v1", runtime, name, title, description, url, contact, license, kernels, nodes}`. A node is
`{id, kernel, args, env, files, limits, policy}`, where the kernel is a digest, as in a checker, and each file is `{blob: digest}` or
`{node, output}`. A node becomes a unit once the outcomes of all nodes it refers to are known. Nodes must not depend on each other in a circle, and of a node with a certificate
policy, others can only read the outputs that the policy names.

### Which values are allowed

Hubs and verifiers refuse everything else as malformed. Only `url`, `contact`, `license` and `source` may be `null`, in an outcome
`exit_code`, and in a retraction `outcome`.

| | |
|---|---|
| `name`, `id`, names of kernels and runs | 1 to 128 letters, digits, `.`, `_` and `-`, beginning with a letter or digit |
| `title`, `contact`, `license` | one line of 1 to 200 characters |
| `description` | up to 10,000 characters, with LF between lines |
| `url`, `source` | up to 2,000 characters, beginning with `http://` or `https://`, no spaces |
| `runtime` | 1 to 128 characters |
| `kernels` | 1 to 1,000 of `name: {digest, source}`. Every kernel and checker that a node uses has to be among them |
| `nodes` | 1 to 50,000. A hub accepts up to 2 MiB for each and 64 MiB for the whole manifest |
| `args` | up to 1,024, each up to 65,536 characters without NUL |
| `env` | up to 1,024. Names are up to 128 letters, digits and `_`, not beginning with a digit, and in a manifest not with `CSCI_`. Values are like arguments |
| `files` | up to 10,000, for a checker including the claimed outputs |
| paths of files | up to 1,024 characters: parts of 1 to 255 letters, digits, `.`, `_`, `+`, `@`, `=` and `-`, separated by `/`, but neither `.` nor `..`. The first part is not `out`, `tmp`, `dev` or `proc`, and in a manifest not `claim`. Nothing can be both a file and a directory |
| names of outputs | `stdout`, `stderr`, or a path of up to 1,000 characters that begins with `out/` |
| `outputs` of an outcome | up to 1,026 |
| `fuel` | 1 to 10^15 |
| `memory_bytes` | 65,536 to 2^32 |
| `output_bytes` | 0 to 2^30 |
| `quorum` | 1 to 9 |
| `outputs` of a policy | 1 to 64, sorted, each once |
| `votes`, `dissent` | up to 64 each |

"Characters" are Unicode code points. Where a line of text is expected, these are refused because they hide, move or reorder what
people read, or mean nothing: U+0000 to U+001F, U+007F to U+00A0, U+00AD, U+061C, U+1680, U+180E, U+2000 to U+200F, U+2028 to
U+202F, U+205F to U+206F, U+3000, U+D800 to U+F8FF, U+FDD0 to U+FDEF, U+FEFF, U+FFF0 to U+FFFB, U+FFFE, U+FFFF, U+13430 to U+1343F,
U+1BCA0 to U+1BCA3, U+1D173 to U+1D17A, U+E0000 to U+E00FF, and U+F0000 to U+10FFFF.

## Evidence

An **attestation** is `{hub, worker, unit, policy, outcome, log: {size, root}}`: the identities, the three digests, and the hub's log
as the volunteer last verified it, with the root written like a digest (`sha256:` and hex). The volunteer computes every digest from
what it fetched and ran. A **vote** is `{attestation, signature}`.

The hub's **log** is a Merkle tree as in [RFC 6962](https://www.rfc-editor.org/rfc/rfc6962), over the prefixed form (kind
`receipt`) of these entries:

| `kind` | other fields |
|---|---|
| `run` | `run`, `submission: {hub, manifest}`, `submitter`, `signature`, `submitted_at` |
| `accept` | `unit`, `policy`, `outcome`, `votes`, `dissent`, `claims: {method, audited, accepted_at}` |
| `audit` | `index` of an acceptance the hub executed again with the same outcome, `audited_at` |
| `retract` | `index` of an acceptance that was wrong, `outcome` the hub got, `reason`, `retracted_at` |

In an acceptance, `votes` are those for the accepted outcome, and `dissent` those for others. `claims` is what only the hub says. It
is no evidence. Its `method` is `quorum`, `certificate` or `audit`.

A **checkpoint** is a signed note in the format of the [C2SP](https://c2sp.org/tlog-checkpoint) transparency log ecosystem. The
origin is the hub's identity, and one extension line commits to the retractions:

```
ed25519:4f0c…
1523
CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=
csci-retracted sha256:52159c09…

— ed25519:4f0c… Az3grlgt…
```

The digest there is of kind `retracted` over the ascending list of the indexes of all retracted entries, without repetition. The
identity in front of the signature is the hub's as well.

## HTTP

Paths start with `/v1/` and consist of segments of letters, digits, `:`, `_` and `-`. There are no query strings. Bodies are JSON
except where noted.

**Requests** that need an identity carry

| Header | |
|---|---|
| `Csci-Identity` | the caller |
| `Csci-Timestamp` | Unix time in seconds, at most 300 off the hub's clock (`time` in `GET /v1/hub`) |
| `Csci-Nonce` | 32 random lowercase hex digits, never used before |
| `Csci-Body-Sha256` | hex digest of the body |
| `Csci-Signature` | over kind `request`: `{hub, method, path, body_sha256, timestamp, nonce}` |

**Answers** to any request with a `Csci-Nonce` carry `Csci-Hub-Signature`, over kind `response`: `{hub, method, path, nonce,
identity, status, body_sha256}`. `identity` is the request's `Csci-Identity`, or empty. The nonce alone would not do: somebody in
between could put it on a question of their own and pass on the hub's genuine answer to that. A client that has pinned a hub's
key treats everything else as a network failure. Files are the exception: their digest is their name.

Errors are `{"error": "…"}` with one of these statuses, and only if the answer is signed do they mean anything:

| Status | What the caller does |
|---|---|
| 401 | sets its clock by `GET /v1/hub`, and signs the request again with another nonce |
| 408, 429, 5xx | tries again later |
| 403, 404, 410 | stops: this is not allowed, not known, or no longer wanted. For a harness, the task is over |
| 400, 409, 413 | gives up: the same request will be refused again. It is malformed, contradicts what the hub knows, or is too large. A harness returns the task with the reason `declined` |

### For volunteers (signed)

| | |
|---|---|
| `POST /v1/workers` | register, or change the name: `{name, platform}`. The name is one line of 1 to 40 characters, the platform `linux-x86_64`, `linux-arm64`, `macos-arm64`, `macos-x86_64`, `windows-x86_64` or `other` |
| `POST /v1/leases` | ask for up to `slots` (1 to 256) tasks that need up to `memory_bytes` each: `{slots, memory_bytes, runtime}`. A task needs 160 MiB, its memory limit, 15 times the size of its kernel, 2.25 times that of its input files and 3.5 times its output limit. Answer: `{leases: [{lease, unit, policy, sizes}], retry_after, waiting, drained}`. `sizes` maps the digests of the kernel and of all input files to their sizes in bytes. `retry_after` are seconds, `waiting` says for how many tasks this volunteer cannot be used and why, and `drained` that there is nothing left to compute |
| `POST /v1/leases/{lease}/heartbeat` | every `heartbeat_seconds`, without a body. 410 means stop |
| `PUT /v1/leases/{lease}/outputs/{digest}` | upload an output (the file itself), at most `output_bytes` for the whole task. Empty files need not be uploaded |
| `POST /v1/leases/{lease}/result` | `{vote, outcome}`, after the uploads. Repeating it is harmless |
| `POST /v1/leases/{lease}/release` | give the task back: `{reason, detail}`, the latter a text of up to 2,000 characters. Reasons: `shutdown` and `cancelled` if the same volunteer may take it again, `declined` and `timeout` if it is not for this computer, and `crashed`, `engine`, `mismatch`, `protocol`, `stack_overflow` and `unsupported` if the sandbox failed |

A lease expires after three intervals without a heartbeat, and the task goes to somebody else. The next heartbeat brings it back to
life as long as the task is undecided and the lease is not older than the hub allows, usually a day. A result is welcome under an
expired lease as well.

### For scientists (signed, by keys the operator allowed)

| | |
|---|---|
| `PUT /v1/blobs/{digest}` | upload a kernel or input file. Files that are already public need not be uploaded |
| `POST /v1/runs` | `{manifest, signature}`. The signature is over kind `submission`: `{hub, manifest}`, with the digest of kind `manifest`. Answer: `{run}` |
| `POST /v1/runs/{run}/cancel` | |

### For everybody

| | |
|---|---|
| `GET /v1/hub` | `{hub, name, version, runtime, time, registration, heartbeat_seconds, max_fuel, max_memory_bytes}` |
| `GET /v1/stats`, `/v1/runs` | what the hub is doing |
| `GET /v1/runs/{run}` | one computation. `manifest` is the digest of the manifest's canonical JSON as a file, to be fetched from `/v1/blobs/`. `progress` has a letter for every task in topological order: `w` waiting, `p` in progress, `c` being checked by the hub, `d` done, `f` failed, `s` skipped, `x` cancelled |
| `GET /v1/runs/{run}/nodes/{offset}` | up to 500 tasks from there on; `next` is where to go on, or `null` |
| `GET /v1/runs/{run}/contributors` | who computed its accepted results |
| `GET /v1/workers`, `/v1/workers/{id}` | volunteers |
| `GET /v1/blobs/{digest}` | a file. Outputs that are not yet accepted do not exist here |
| `GET /v1/log/checkpoint` | the current checkpoint (text) |
| `GET /v1/log/entries/{index}` | one entry |
| `GET /v1/log/leaves/{size}` | the hashes of the first `size` entries, 32 bytes each |
| `GET /v1/log/retracted/{size}` | `{retracted: [index, …]}` by the first `size` entries |
| `GET /v1/log/inclusion/{index}/{size}`, `/v1/log/consistency/{first}/{second}` | `{proof: [hash, …]}` as in RFC 6962, the hashes in base64 |
| `GET /v1/log/recent` | the latest entries in brief, for the dashboard |
| `GET /healthz` | 200 or 503 |

A size beyond the end of the log is an error (400).

## What a harness must do

1. Pin the hub's identity on first contact and refuse a different one later.
2. Check that it computes correctly, with the reference kernel, before asking for work.
3. Compute the unit's key, the policy's digest and the outcome's digest itself. Never sign a value the hub supplied.
4. Accept a checkpoint only with a consistency proof from the last one it accepted, keep both if there is none, and stop.
5. Never report a host error as an outcome.

## Bundles

A bundle is a zip archive with these members, all of them in canonical JSON unless noted:

| | |
|---|---|
| `bundle.json` | `{schema: "csci/bundle/v1", hub, run, nodes: {id: index}, retracted}`: the hub's identity, the index of the `run` entry, the index of each task's `accept` entry, and the indexes of all retracted entries |
| `manifest.json` | the manifest |
| `checkpoint` | the hub's checkpoint (text), with the hub's signature and no other |
| `leaves` | the hashes of all entries that the checkpoint covers, 32 bytes each, so there can be 2^25 entries |
| `entries/{index}.json` | the entries that `bundle.json` names, and no others |
| `blobs/{hex digest}` | the needed files, and no others |

Needed are: every kernel in the manifest's `kernels`, every input file of every task, whether it comes from the manifest or from
another task, all outputs of tasks under a certificate policy, and all outputs of tasks that no other task reads from. Every task
must have succeeded; there are no bundles of partial results. No blob and no list of hashes is larger than 1 GiB, and nothing else
larger than 64 MiB.

Whoever is told that a bundle is fine believes everything they find in it. So it holds nothing that was not checked, and no program
may find something else in it than the verifier did. A zip file says most things twice, and programs differ in what they believe.
Hence there is only one valid way to write one, down to the last byte outside the compressed content:

- The members follow each other from the first byte on, then their directory in the same order, then the end, and nothing else.
- Every member is stored or deflated, and what is deflated ends where its member ends. Flags and disk numbers are 0, times and dates
  say midnight on 1 January 1980, and there are no comments. It takes version 2.0 to extract, and it was made by the same version on
  Unix (3), with the external attributes `0o644 << 16` and the internal attributes 0.
- CRC-32 and both sizes are given in front of the member as well as in the directory.
- If a member begins beyond 2^31 - 1, its directory entry says offset 2^32 - 1, version 4.5 twice, and has the ZIP64 field with the
  real offset alone. There are no other extra fields.
- If there are more than 65,535 members, or the directory begins beyond 2^31 - 1 or is larger than that, the end consists of the
  ZIP64 record (56 bytes, made by and for version 4.5, on system 0), its locator, and the usual record, in which numbers that do not
  fit are all ones.
  Otherwise it is the usual record alone.

A verifier refuses anything else, also a JSON file that is not in canonical form, and checks in this order:

1. the checkpoint's signature, and that the leaves give its root;
2. the list of retractions;
3. that every entry is in the tree;
4. that the submission is signed and names this manifest;
5. every node, derived again from its checked predecessors: its receipt is for this work or for a success that certainly would
   have been the same under this node's limits, it was verified under the scientist's policy, and it is not retracted;
6. all votes, for and against: each names this hub and the unit and policy of its receipt. Its signature is valid. It shows the log
   as it was before the receipt. No two are from the same identity, and none is from the hub's. Those under `votes` name the accepted
   outcome, those under `dissent` another one;
7. that exactly the needed files are there, each with the digest it is named after.

Then it runs all checkers and as many tasks as it is told to. Before it says that something is wrong, it must have got the same
contradicting result twice and have passed its own self-test.
