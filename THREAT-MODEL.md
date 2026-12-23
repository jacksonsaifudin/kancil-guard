# Threat model

kancil-guard is **change control** for agent skills and MCP configs:
it makes the approved state explicit, pinned, and signed, and alarms
when reality drifts from it. It is not proof that a skill is safe.

## What it does

| Layer | Mechanism | Guarantee |
|---|---|---|
| Detection | Deterministic offline rules over skill text, scripts, MCP configs | Known risky patterns are visible before approval. Heuristic: paraphrases and layered encodings can evade it. |
| Integrity | SHA-256 per file, manifest hash for dependency trees, symlink targets pinned, directory modes pinned (root and empty included) | Any content/mode/permission/finding change after approval is drift, including a finding that disappears. A path that cannot be scanned pins no content and can never be approved: `lock` refuses it and `verify` alarms on a lock containing it. |
| Authenticated approval | Ed25519 signature over the whole lock, policy embedded | Whoever edits the lock cannot re-pin a tampered tree — **if** CI pins `--require-signature --pubkey` from a protected source. Without that, a signature only proves *some* key signed. |
| Policy bar | Presets / custom policy, embedded and signed | `verify` re-applies the approved bar; a weaker bar passed on the command line is refused. The bar is only an organisational bar if the expected policy comes from outside the change under review. |
| Freshness | Signed monotonic `generation` chained by `prev_digest`, issue/expiry timestamps; `--min-generation`, `--expect-digest`, or a `--state` high-water mark | An old tree plus its old signed lock alarms instead of verifying — **if** the pinned generation/digest or the state file lives somewhere the rollback cannot reach (see limits below). Without one of those pins, freshness is not checked beyond expiry. |

## What it does not do

- **Freshness is only as strong as the pin.** `--min-generation` and
  `--expect-digest` must come from protected configuration, and the
  `--state` file must live outside the scanned tree where whoever can
  roll back the tree cannot also roll back or delete it: deleting the
  state file resets the mark, and an ephemeral CI runner deletes it
  every run. The mark remembers only the newest accepted approval, so
  of two signed branches the one that reaches a higher generation
  first wins; a fork alarms only against the recorded generation.
  Expiry and issue-time checks read the verifying machine's clock.
  Whoever holds the signing key can always sign a higher generation:
  the mark stops replay of old approvals, not new ones.
- **Runtime enforcement.** `verify` and the agent reading the files
  are separate moments (TOCTOU). A symlink's target string is pinned,
  not the bytes behind it; an MCP command is pinned, not the package
  or image it later resolves (pin exact versions/digests, and the
  unpinned-runner rule flags the common floating shapes).
- **Key compromise.** Whoever holds the private key can sign a new
  lock, at any higher generation. There is no revocation list: rotate
  by generating a new key, re-signing, updating every pinned `.pub`,
  and deleting each `--state` file by hand (a different signer than
  the recorded one alarms rather than re-anchoring). Old signatures
  from a leaked key cannot be distinguished from honest ones.
- **Extended attributes, ACLs and ownership are not pinned.** File
  and directory modes (including setuid/setgid bits) are pinned, but
  extended attributes — notably the Linux `security.capability`
  xattr, which can grant a binary privileges without any mode
  change — POSIX ACLs, and owner/group ids are not recorded, because
  reading them portably needs platform APIs beyond the standard
  library. A capability xattr added after approval is therefore not
  drift. Treat executables in an approved tree as trusted code, or
  strip xattrs (`setfattr -x security.capability`) before approving.
- **Malware detection.** Findings are risk signals for a human
  decision, with false positives on documentation and fixtures.
  `balanced` deliberately allows pinning high findings after review;
  it refuses critical findings, secret access, and exfiltration.
  `strict` refuses high+, injection, unpinned/plain-HTTP MCP, and
  anything unscanned, and requires a signed lock — expect it to fail
  on ordinary checkouts containing binaries or dependency trees.
- **Exceptions are approvals.** `allow` entries should carry
  `reason`, `owner`, `expires`, and the `sha256` they were approved
  for; an expired or hash-mismatched exception stops applying.

## Recommended gate

See `examples/github-actions.yml`: pinned tool version,
`--require-signature --pubkey` from the protected default branch,
expected policy restated in CI, a `--min-generation` (or
`--expect-digest`) pin from a protected variable, no private key in
PR jobs. On machines with persistent storage, `verify --state` keeps
the high-water mark between runs instead.
