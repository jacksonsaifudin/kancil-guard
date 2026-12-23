# Contributing

Issues and pull requests are welcome.

Before sending a change, run the same checks CI runs:

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

A new scan rule needs a test with the malicious shape and, just as
important, a test that the honest shape next to it stays clean —
false positives are what make people stop running a scanner. A fix
for a bypass needs the bypass as a regression test.

Keep the binary offline: no network calls, no telemetry, no uploads.
