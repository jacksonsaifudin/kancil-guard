# Security

kancil-guard is change control for agent skills and MCP configs, not a
malware detector. [THREAT-MODEL.md](THREAT-MODEL.md) states plainly
what it does and does not guarantee.

If you find a way to make `verify` pass on a tree that drifted from
its signed lock, a rule bypass that hides a critical finding, or a
secret leaking into `skills.lock` or a report, please open a GitHub
issue with a minimal reproduction (a small skill tree plus the exact
commands). Do not include real private keys or credentials in the
report — a throwaway key generated for the reproduction is fine.
