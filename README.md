# kancil-guard

Scan agent skills and MCP configs locally, pin what you approved in
`skills.lock`, and get an alarm when anything changes afterwards.

Skills and MCP servers are code your agent runs with your permissions.
They get installed from the internet, updated quietly, and their tool
descriptions steer the agent. kancil-guard is change control for that
surface, in one small offline binary: no uploads, no account.

## Install

Linux and macOS. Key generation reads `/dev/urandom` and file modes
are pinned Unix-style, so Windows is not supported yet.

```sh
git clone https://github.com/jacksonsaifudin/kancil-guard
cd kancil-guard
cargo install --path . --locked
kancil-guard --version
```

Or just try it on the bundled demo skill:

```sh
cargo run --release -- scan examples/demo-skill
```

## Quick start

```sh
# Look before you approve
kancil-guard scan ~/.claude/skills .mcp.json

# Pin the approved state
kancil-guard lock ~/.claude/skills .mcp.json

# Later, or in CI: fail if anything drifted
kancil-guard verify
```

To also stop whoever can edit `skills.lock` from quietly re-pinning a
tampered tree, sign the lock (see [Signing](#signing-skills-lock)):

```sh
kancil-guard keygen                              # once; keep the key private
kancil-guard lock --sign-key kancil-guard.key ~/.claude/skills .mcp.json
kancil-guard verify --require-signature --pubkey kancil-guard.key.pub
```

`verify` exits `2` and names what changed: added/removed files, content
hashes, skill name/description swaps, new permissions, new findings,
executable-bit flips, and MCP server command changes. Roots are stored
as given (relative roots stay portable; a symlinked root is
re-resolved at verify time, so retargeting it is drift). Explicit
verify paths must match the recorded roots — pass `--relocate` when
the tree legitimately moved. A lock that exists but does not validate
is an alarm (exit `2`), not an infra error. See
[THREAT-MODEL.md](THREAT-MODEL.md) for what this does and does not
guarantee (freshness limits, runtime TOCTOU, key compromise), and
[`examples/github-actions.yml`](examples/github-actions.yml) for a
reference CI gate.

## What scan checks

Deterministic rules over skill text, scripts and MCP configs:

- prompt injection ("ignore previous instructions", "do not tell the
  user", hidden zero-width text)
- secret access (`~/.ssh`, `.env`, credential files, env dumps)
- exfiltration (webhooks, reverse shells, `curl -d @file`)
- remote code execution (`curl | sh`, `eval`, base64 decode-and-run)
- destructive commands, persistence (crontab, shell rc files)
- MCP shapes (JSON/JSONC/TOML/YAML, `mcpServers`/`servers`/OpenCode
  schemas, all merged if several are present; shell/env wrappers
  unwrapped): unpinned
  `npx -y` / `uvx` / `pnpm dlx` / `docker run :latest` servers, plain-HTTP URLs,
  secret env vars handed to a server (names only; command args, URLs and
  descriptions are redacted before pinning, so the lock is safe to commit)
- symlinks inside a tree are pinned, never followed (an explicitly named
  root symlink is resolved); dependency/VCS trees (`node_modules`, `.venv`,
  `.git`, ...) are pinned by manifest hash with scripts and text/config
  files inside still rule-scanned (bounded; anything past the bound is
  reported as manifest-only)
- binary files are hashed, pinned and flagged `scan.unscanned` — never
  silently clean; large files are scanned as a stream to the last line
  (findings are capped per rule for reporting, never for judging, so
  padding cannot hide a critical line)
- every directory — root and empty ones included — is pinned with its
  mode, so a `chmod` on a directory is drift
- a path that cannot be scanned at all (too deep, unreadable) is a
  scan-error placeholder that pins no content: `lock` refuses it under
  every policy and `verify` alarms on a lock containing one
- a disabled MCP server's findings are recorded at capped severity and
  marked disabled, never dropped; enabling it is drift and the finding
  returns at full severity

A finding is not proof of malice — plenty of honest skills fetch URLs
and run shell commands. The point is that the risk is visible before
approval, and pinned afterwards, so a quiet update cannot widen it
without tripping `verify`.

## Reports and CI

```sh
kancil-guard scan --format md    ./skills > report.md
kancil-guard scan --format sarif ./skills > results.sarif
kancil-guard scan --fail-on medium ./skills   # exit 1 at medium+
```

Exit codes: `0` clean, `1` findings at/above `--fail-on` (default
`high`) or a policy violation, `2` verify drift, a policy
violation/mismatch, a missing/invalid lock signature, or a failed
anti-rollback check (rolled back, forked, expired, below the pinned
generation), `3` usage/IO error. Snippets in reports have secret-looking tokens
redacted, so a report is safe to share.

## Policy presets

A policy is the approval bar on top of raw findings. Three presets:

```sh
kancil-guard scan --preset observe  ./skills   # report only, never refuse
kancil-guard lock --preset balanced ./skills   # refuse critical findings,
                                               # secret access, exfiltration
kancil-guard lock --preset strict --sign-key kancil-guard.key ./skills
                                               # refuse high+, injection,
                                               # unpinned/plain-HTTP MCP,
                                               # anything unscanned;
                                               # the lock must be signed
```

`scan` exits `1` on a violation, `lock` refuses to pin a violating
tree, and the effective policy is embedded in `skills.lock` — covered
by the signature — so `verify` re-applies exactly the bar that was
approved and exits `2` on a violation. Passing a different policy to
`verify` than the one embedded is refused, so a weaker bar cannot be
substituted quietly. An explicit `--fail-on` overrides the preset's
scan threshold, but never silences a policy violation. When a policy
also sets a deny bar (the presets do), `fail_on` is the scan threshold
and `lock`/`verify` enforce the deny rules, so a tree that locks under
a preset also verifies under it; a policy whose only finding bar is
`fail_on` has that bar enforced by `lock`, `verify` and `sign` too. `sign` refuses
to sign a lock that violates its own embedded policy. Strict's
`deny_unscanned` includes dependency/VCS trees (`node_modules`, `.git`,
...) and binaries, so strict is for pure skill trees. A signature
proves who approved the bar only when CI also pins `--pubkey`.

For a team bar, write a custom policy JSON (`--policy <file>`, see
[`examples/policy.json`](examples/policy.json)): `name`, `fail_on`
(`null` = report only), `deny_at_or_above`, `deny_rules` (rule ids or
`prefix.*`), `deny_permissions`, `deny_unscanned`, `require_signature`,
and path-scoped `allow` exceptions (`{"path": "...", "rule": "..."}`,
where `rule` may also be `permission:<name>`; add `reason`, `owner`,
`expires` (`YYYY-MM-DD`) and the approved content `sha256` — an
expired or hash-mismatched exception stops applying). A custom policy
may not borrow a preset's name unless it restates that preset — and
the same check applies to the policy embedded in a lock, so a
hand-edited `"strict"` with no rules alarms instead of verifying. A
policy that refuses nothing is refused too; only an exact `observe`
restatement may be report-only. Unknown fields,
unknown permissions and malformed patterns are refused — a typo fails
closed instead of silently weakening the bar.

## skills.lock

JSON, meant to be committed and diffed. Per file it pins the SHA-256,
size, executable bit, skill name/description, MCP server commands
(env key names only), inferred permissions and the rule ids that
fired. It also records the approval's `generation`, the digest of the
lock it replaced (`prev_digest`), and when it was issued — see
[Anti-rollback](#anti-rollback). Commit it next to the skills it
covers; review lock diffs the way you review `Cargo.lock` diffs.

## Signing skills.lock

An unsigned lock has an obvious hole: anyone who can edit the tree can
also edit `skills.lock`, update the pinned hashes to match, and
`verify` passes. Signing closes it with an Ed25519 signature over the
whole lock (version, tool, roots and every entry):

```sh
# Once: creates kancil-guard.key (mode 0600) and kancil-guard.key.pub.
# Refuses to overwrite an existing key.
kancil-guard keygen

# Sign while pinning, or sign an existing lock in place
# (re-signing replaces the previous signature):
kancil-guard lock --sign-key kancil-guard.key ~/.claude/skills .mcp.json
kancil-guard sign --sign-key kancil-guard.key

# In CI, require a signature from exactly your key:
kancil-guard verify --require-signature --pubkey kancil-guard.key.pub
```

`verify` checks the signature before it trusts anything in the lock:
a lock edited after signing fails with `signature INVALID` and exit
`2`, even if its hashes match the tree. `--pubkey` takes the public
key as hex or as a file (the `.pub` file), and fails if the lock was
signed by a different key or not signed at all. `--require-signature`
fails on an unsigned lock; without either flag an unsigned lock still
verifies (older locks keep working) but prints an `unsigned` warning.
Reformatting the lock JSON does not break the signature; changing any
pinned value, including entry order, does.

**Never commit the private key**, and keep it outside the scanned
tree — `lock` refuses a signing key inside a root it is pinning, and
warns if the key file is group/world-readable. Commit the `.pub` file
instead; it is what CI pins with `--pubkey`.

Honest limits: whoever holds the private key can sign a new lock, so
protect it like any release key and rotate it (new `keygen`, re-sign,
update the pinned `.pub`) if it may have leaked. A signature proves
who approved the pinned state, not that the state is safe — `scan`
findings still need a human decision before you sign them.

## Anti-rollback

A signature cannot stop rollback on its own: an old tree plus its old
signed lock still verify together. So every `lock` also stamps the
approval with a `generation` (a validly signed replaced lock's
generation + 1; a fresh lock is 1, and an unsigned or invalidly signed
lock's claimed generation is never inherited — the chain restarts at 1
with a warning), the replaced lock's digest (`prev_digest`), and
`issued_at` — all covered by the signature, so none of them can be
edited afterwards. `sign` never refreshes them: re-signing an old lock
does not make it a new approval. `lock --valid-days N` adds an
`expires_at`; `verify` always refuses an expired lock, and one issued
implausibly far in the future (over 300 seconds of clock skew). Both
read the verifying machine's clock, so they are only as honest as it
is.

Freshness itself has to be pinned from somewhere the rollback cannot
reach. Three ways, in increasing order of statefulness:

```sh
# Pin a minimum generation (bump it in protected CI config whenever
# you approve a new generation):
kancil-guard verify --require-signature --pubkey kancil-guard.key.pub \
  --min-generation 7

# Pin one exact lock by digest (`lock` prints it; reformatting the
# JSON does not change it). Works for unsigned locks too:
kancil-guard verify --expect-digest <64-hex>

# Or keep a high-water mark: after a fully successful verify, the
# newest accepted generation and digest are recorded, and anything
# older — or a different lock at the same generation (a fork) —
# alarms from then on:
kancil-guard verify --state ~/.local/state/kancil-guard/state.json
```

`--min-generation` and `--state` require a signed lock: a generation
in an unsigned lock can be forged by anyone who can edit the file, so
it anchors nothing. Locks written before generations existed still
verify normally, but those two checks refuse them until the next
`lock` starts the chain. A failed verify (drift, policy, signature)
never advances the state mark, and a malformed state file is an alarm,
never a silent reset. The immediate successor of the recorded
generation must also name the recorded digest in its `prev_digest`,
and the mark is updated under a lock file (`<state>.lock`) so
concurrent verifies cannot record an older or forked mark.

Honest limits: anti-rollback is only as strong as where the pin or
state lives. Keep `--min-generation`/`--expect-digest` values in
protected CI configuration, and the state file outside the scanned
tree where whoever can roll back the tree cannot delete it — deleting
the state file resets the mark, and the next successful verify starts
a fresh one. (On an ephemeral CI runner the state file is deleted
every run, so pin a generation or digest there instead.) Rotating the
signing key means deleting the state file by hand: a lock signed by a
different key than the recorded one alarms rather than re-anchoring
quietly. And whoever holds the signing key can always sign a higher
generation — the mark stops replay of old approvals, not new ones.

## Build

```sh
cargo build --release
```

Rust, four dependencies (`serde`, `serde_json`, `sha2`,
`ed25519-dalek`). Works fully offline; key generation reads
`/dev/urandom`.

## License

Apache-2.0
