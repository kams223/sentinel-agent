# Sentinel

Sentinel is a commercial, cross-platform ambient cybersecurity AI daemon
for Windows, macOS, and Linux laptops. It protects endpoints against
automated and AI-driven attacks with two tiers of defense.

1. A deterministic, sub-millisecond Rust fast path uses canary tripwire
   files and behavioral rules to detect threats and can immediately freeze
   them through process suspension when enforcement is enabled.
2. An asynchronous open-weight LLM forensic triage layer, `sentinel-brain`,
   analyzes sanitized telemetry and sends results over local IPC to a
   desktop companion UI.

## Engineering rules

- Keep all shared domain types and traits in `sentinel-core`. It must
  contain zero OS-specific imports.
- Isolate all OS syscalls in the corresponding platform crate:
  `sentinel-os-linux`, `sentinel-os-macos`, or `sentinel-os-windows`.
- Use `tokio` for asynchronous I/O. Run SQLite operations inside
  `tokio::task::spawn_blocking`.
- Forbid `.unwrap()` and `.expect()` in production daemon paths. Handle
  or propagate errors explicitly.
- Default to `audit_only = true`. In audit mode, record what would have
  happened and leave processes running. Never kill processes automatically.
- After every task, run both `cargo check --workspace` and
  `cargo test --workspace`.
