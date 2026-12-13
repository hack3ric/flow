# Repository Guidelines

## Project Structure

Flow receives BGP flowspec routes and translates them into Linux firewall rules and routing entries. The Rust 2024 workspace contains the `flow` binary and the `xtask/` development tools.

- `src/main.rs` runs the daemon and CLI. Define arguments in `src/args.rs` and handle local status queries in `src/ipc.rs`.
- `src/bgp/` handles BGP sessions, message parsing, and flowspec routes.
- `src/kernel/linux/nft.rs` translates filters into nftables rules. `src/kernel/rtnl.rs` manages routes and policy rules.
- `install/` contains systemd and sysusers files. `debian/` holds package maintenance scripts.

## Build and Run Locally

- `cargo build` builds the debug binary.
- `cargo run -- --run-dir target/run run -f flow.conf` starts Flow with a writable socket directory. The checked-in configuration listens on `[::1]:1179` and enables dry-run mode, leaving kernel settings unchanged.
- `cargo run -- --run-dir target/run show` queries that instance from another terminal.
- `cargo xtask gen` generates man pages and shell completions under `target/assets/`.

## Coding Style

Follow `rustfmt.toml` with two-space indentation and a 120-column limit. Use `snake_case` for modules and functions, `UpperCamelCase` for types, and `SCREAMING_SNAKE_CASE` for constants. Match CI by running `cargo +nightly fmt -- --check` and `RUSTFLAGS="-Dwarnings" cargo +nightly clippy`.

Inside comments and documentations, avoid Unicode section sign (§) and em dashes (—). When mentioning an RFC/draft section, simply use "Section".

Use "flowspec" (like a normal English noun) instead of "Flowspec", "FlowSpec", "Flow-Spec", etc. *unless it's a verbatim reference*, like the draft name "BGP Flow-Spec Redirect-to-IP Action".

## Testing

Keep unit tests beside the implementation in a `#[cfg(test)]` module. Use descriptive names such as `test_flow_attr`, `#[test_case]` for parameterized cases, and Tokio for async tests. Put daemon and kernel scenarios in `src/integration_tests/`. Add regression tests for non-trivial fixes. Prefer extending existing tests when practical. Avoid redundant coverage. CI sets no coverage percentage.

- `cargo test -- --skip integration_tests` runs unit tests only.
- `cargo xtask unshare test` runs the full Linux suite in isolated user and network namespaces. Install BIRD and ExaBGP first. Avoid running kernel tests as root on the host because network changes can persist.

## Commits and Pull Requests

Start commit subjects with a type and optional scope, then use an imperative verb. For example, `fix(nft): normalize fractional traffic rates`. In pull requests, describe the behavior change, link relevant issues, and list checks run. Mention any integration tests you skipped and why.
