# kancil-guard

Scan agent skills and MCP configs locally, pin what you approved in
`skills.lock`, and get an alarm when anything changes afterwards.

Skills and MCP servers are code your agent runs with your permissions.
They get installed from the internet, updated quietly, and their tool
descriptions steer the agent. kancil-guard is change control for that
surface, in one small offline binary: no uploads, no account.

## Install

Linux and macOS. Key generation reads `/dev/urandom` and file modes
are pinned Unix-style, so Windows is not supported yet (see
[Roadmap](#roadmap)).

No prebuilt binaries are published yet, so install from source. You
need a Rust toolchain (`cargo`) and `git`:

```sh
git clone https://github.com/jacksonsaifudin/kancil-guard
cd kancil-guard
cargo install --path . --locked
kancil-guard --version
```

`--locked` builds with the exact dependency versions in `Cargo.lock`.
The binary lands in `~/.cargo/bin`, so make sure that directory is on
your `PATH`.

Or just try it on the bundled demo skill, without installing:

```sh
cargo run --release -- scan examples/demo-skill
```

When prebuilt release binaries are published, each release should
ship a SHA-256 checksum file next to the assets. Before running a
downloaded binary, verify it against that checksum (adjust the file
name below to the one the release provides) — on Linux:

```sh
sha256sum -c SHA256SUMS
```

On macOS, use `shasum -a 256 -c SHA256SUMS` instead. Only run the
binary if the check reports `OK` for the file you downloaded; a
mismatch means the download is corrupt or was tampered with, and it
should be deleted, not run. Until such assets exist, building from
source as above is the supported install path.

## Quick start

The recommended flow pins a **signed** lock under a policy preset, so
whoever can edit `skills.lock` cannot quietly re-pin a tampered tree.
Adjust the paths to the skills and MCP configs you actually use:

```sh
# 1. Look before you approve
kancil-guard scan ~/.claude/skills .mcp.json

# 2. Once: create your signing key. Keep kancil-guard.key private,
#    outside the scanned tree, and never commit it.
kancil-guard keygen

# 3. Pin the approved state, signed, under the strict preset
kancil-guard lock --preset strict --sign-key kancil-guard.key \
  ~/.claude/skills .mcp.json

# 4. Later, or in CI: fail if anything drifted, and require your key
kancil-guard verify --require-signature --pubkey kancil-guard.key.pub
```

`strict` refuses high-severity findings, prompt injection,
unpinned or plain-HTTP MCP servers, and anything it cannot scan
(binaries, dependency trees such as `node_modules`). If your tree
legitimately contains those, use `--preset balanced` in step 3
instead — it still refuses critical findings, secret access and
exfiltration patterns, and the lock is still signed. See
[Policy presets](#policy-presets) and
[Signing](#signing-skills-lock). An unsigned lock
(`kancil-guard lock <path>...` with no key) still works, but anyone
who can edit the lock can re-pin a changed tree, so it is not the
recommended default.

## Mulai cepat (Bahasa Indonesia)

Alur yang disarankan: kunci keadaan yang disetujui dalam
`skills.lock` yang **ditandatangani**, lalu periksa lagi nanti.
Sesuaikan path dengan skill dan konfigurasi MCP yang kamu pakai:

```sh
# 1. Lihat dulu sebelum menyetujui
kancil-guard scan ~/.claude/skills .mcp.json

# 2. Sekali saja: buat kunci penandatangan. Simpan kancil-guard.key
#    secara privat, di luar pohon yang dipindai, jangan di-commit.
kancil-guard keygen

# 3. Kunci keadaan yang disetujui, ditandatangani, preset strict
kancil-guard lock --preset strict --sign-key kancil-guard.key \
  ~/.claude/skills .mcp.json

# 4. Nanti, atau di CI: gagal bila ada yang berubah, wajib tanda
#    tangan dari kuncimu
kancil-guard verify --require-signature --pubkey kancil-guard.key.pub
```

Preset `strict` menolak temuan tingkat tinggi, injeksi prompt,
server MCP yang tidak terpin atau memakai HTTP polos, dan apa pun
yang tidak bisa dipindai. Bila pohonmu memang berisi berkas seperti
itu, pakai `--preset balanced` pada langkah 3 — lock tetap
ditandatangani. `verify` keluar dengan kode `2` dan menyebutkan apa
yang berubah.

`verify` exits `2` and names what changed: added/removed files, content
hashes, skill name/description swaps, new permissions, new findings,
executable-bit flips, and MCP server command changes. A relative root
is stored relative to the lock file's directory, so verify scans the
same tree from any working directory (a symlinked root is re-resolved
at verify time, so retargeting it is drift). The lock file itself is
written mode `0600` on Unix; it is meant to be committed, and a git
checkout normalises the mode. Explicit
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
  schemas, all merged if several are present; shell/env/timeout/volta
  wrappers unwrapped): unpinned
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

Snippets in reports have secret-looking tokens redacted, so a report
is safe to share.

### Exit codes

Scripts and CI should branch on the exit code, not on the wording of
the text output:

| Code | Meaning | Typical commands |
| --- | --- | --- |
| `0` | Clean / verified / done | `scan` with no findings at/above the threshold, `verify` with no drift, successful `lock`, `keygen`, `sign`, `--help`, `--version` |
| `1` | Findings or a policy refusal | `scan` findings at/above `--fail-on` (default `high`) or a policy violation; `lock` refusing to pin (policy violation, a policy that requires a signature but no `--sign-key` was given, or a path that could not be scanned); `sign` refusing a lock that violates its own embedded policy |
| `2` | Verify alarm: do not trust the tree or the lock | Drift from the pinned state, a policy violation or a policy that differs from the one embedded in the lock, a missing/invalid/wrong-key signature when one is required, a failed anti-rollback check (rolled back, forked, expired, issued implausibly far in the future, below `--min-generation`, or a digest mismatch), or a `skills.lock` that exists but does not validate |
| `3` | Usage or I/O error: the check did not run | Unknown command or option, a missing path or lock file, an unreadable file, or a lock output that already exists and is not a valid `skills.lock` |

Note the split between `2` and `3` for the lock itself: a lock file
that is missing or unreadable is an I/O error (`3`), while a lock
that exists but is malformed or tampered with is an alarm (`2`).

### Machine-readable output

What exists today:

- `scan --format sarif` writes SARIF 2.1.0 JSON (findings as SARIF
  results; policy violations ride along as `policy.violation`
  results), which GitHub code scanning and other SARIF consumers can
  ingest.
- `skills.lock` itself is JSON, meant to be committed and diffed.
- The exit codes above are the stable gating signal for CI.

There is no `--format json` for `scan` or `verify` today, and the
human-readable text output is not a stable interface — do not parse
it. Use SARIF for findings and the exit code for pass/fail.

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
cargo build --release --locked
cargo test --locked
```

Rust, four dependencies (`serde`, `serde_json`, `sha2`,
`ed25519-dalek`). Works fully offline; key generation reads
`/dev/urandom`. The test suite currently has 135 tests, and the
release binary is about 1.1 MiB (1,204,488 bytes measured on Linux
x86_64; the exact size varies by platform and toolchain). The CI
workflow in `.github/workflows/ci.yml` is configured to run
formatting, clippy, the test suite and a release build on Ubuntu and
macOS, plus secret-scanning and dependency-audit jobs.

## Roadmap

- **Prebuilt binaries.** Not published yet — install from source for
  now (see [Install](#install)). The plan is per-platform release
  assets with a SHA-256 checksum file, so a downloaded binary can be
  verified before it is run.
- **Windows.** Not supported yet. Key generation reads
  `/dev/urandom`, the private key's protection relies on Unix file
  modes (`0600`), and drift detection pins Unix notions such as the
  executable bit and symlinks. Supporting Windows means replacing
  those with the platform equivalents — an OS random source, ACLs
  for the key file, and a considered mapping for executable bits,
  symlinks and path handling — and adding a Windows CI runner before
  support is claimed. Until then, run kancil-guard on Linux or macOS
  (including in CI) to check a tree that will be used on Windows.

## Glossary

- **Skill** — a bundle of instructions and often scripts (for
  example a `SKILL.md` plus helpers) that an agent loads and follows
  with your permissions.
- **MCP** — Model Context Protocol: a standard way for an agent to
  connect to external tool servers. An MCP config names the command
  or URL of each server, so a changed config can change what code
  your agent runs.
- **Lockfile** — here, `skills.lock`: the committed JSON record of
  exactly what was approved (hashes, permissions, findings, policy),
  so later changes can be detected instead of silently accepted.
- **Drift** — any difference between the tree as it is now and the
  state pinned in the lockfile: added, removed or changed files,
  new permissions or findings, changed MCP commands, and so on.
  `verify` exits `2` on drift.
- **Generation** — a counter stamped into each signed lock,
  increasing by one with every new approval and chained to the lock
  it replaced. Pinning a minimum generation (or recording a
  high-water mark) is what stops an old tree plus its old signed
  lock from being replayed.
- **Preset** — a named policy bar (`observe`, `balanced`, `strict`)
  deciding which findings refuse a lock. The chosen policy is
  embedded in the lock and covered by the signature, so `verify`
  re-applies exactly the bar that was approved.
- **SARIF** — Static Analysis Results Interchange Format, a standard
  JSON format for scanner findings. `scan --format sarif` emits
  SARIF 2.1.0 for tools such as GitHub code scanning.
- **Ed25519** — the digital-signature scheme used to sign
  `skills.lock`. The private key signs; anyone with the public key
  (`.pub` file) can check the signature but cannot forge one.

## The Kancil family

- **[Kancil](https://github.com/jacksonsaifudin/kancil)** — a small Rust
  agent runtime with hard budget caps, no double spending after a crash,
  exact-action approvals, and a tamper-evident audit log.
- **Kancil Guard** (this repo) — pin approved skills and MCP configs in a
  signed `skills.lock` and alarm on drift.
- **[Kancil Preflight](https://github.com/jacksonsaifudin/kancil/tree/main/preflight)**
  — a pre-launch audit checklist and report generator for AI-built apps
  and agents.

## License

Apache-2.0
