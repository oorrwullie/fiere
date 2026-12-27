# Contributing to Fiere

Start with the problem, not a proposed mechanism. Read the [architecture](docs/architecture.md) and [Forge Rules](AGENTS.md). Fiere is intentionally small: use Go's standard library and native Linux facilities, preserve bilateral trust, and keep application authentication outside Fiere.

Use a coherent pull request with observable behaviour and appropriate verification. For Go changes run `make check` on Linux with Go 1.24+. For packaging changes verify staged installation and relevant packages. Documentation-only changes need link and content review, not unrelated application tests. Report what actually ran and what remains unverified. Never include private keys or trust files in reports.

Physical commissioning is separate from automated acceptance. Do not deploy on someone else's machines without approval.
