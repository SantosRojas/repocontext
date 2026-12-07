# Contributing

1. Keep the domain crate independent from CLI, MCP and transport concerns.
2. Add unit/integration tests for every new filter, security boundary and renderer.
3. Do not relax security defaults without documenting the risk and adding an explicit opt-in.
4. Keep MCP stdout exclusively for protocol messages; use `tracing` for diagnostics.
5. Run before submitting:

   ```bash
   cargo fmt --all
   cargo test --workspace
   cargo clippy --workspace --all-targets -- -D warnings
   ```

6. Keep dependencies centralized in the workspace manifest and prefer existing crates over custom protocol or parser implementations.
