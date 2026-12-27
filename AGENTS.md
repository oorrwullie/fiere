# Fiere Forge Rules

- The beauty is in its simplicity. Use reductive engineering, native Linux
  capabilities and Go's standard library. No third-party Go dependencies.
- ADR-001 and the roadmap in the Fiere Space govern architecture. Explicit
  bilateral machine trust, no transitive authority, discovery is untrusted.
  Application authentication stays with applications.
- Deliver the smallest complete useful behavior. Test observable promises,
  security boundaries and demonstrated regressions; prefer real sockets.
- Use coherent PRs and change-appropriate checks. Review the exact candidate
  before merging. Independent reproducible verification may substitute for
  hosted CI; never describe unexecuted tests as passing.
- Start the next coherent increment while checks run where practical. Fix
  defects discovered during implementation and review. Retry transient GitHub
  access failures. Track production/test Go LOC and dependencies separately.
- No automatic model or effort escalation, production deployment, purchases,
  credential changes or unrelated repository changes.
- Use a conventional Makefile, staged installation, cross-compilation,
  Debian packaging and Unix man pages; no implicit service starts.
