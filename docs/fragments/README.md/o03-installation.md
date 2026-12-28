## Installation

Configure `cargo-strict` for the analyzer packages and `cargo-upgrade` for their Rust syntax and derive dependencies. Install the Rust subcommand or the standalone multi-language binary with Rust `1.100` or newer.

```sh
cargo install --registry cargo-strict cargo-dupes
cargo install --registry cargo-strict code-dupes
```

To build the binaries from a checkout, run these commands at the workspace root.

```sh
cargo install --path cargo-dupes   # the cargo subcommand
cargo install --path code-dupes    # optional: the multi-language CLI
```

You can also run the Rust analyzer directly from the workspace.

```sh
cargo run -p cargo-dupes -- report
```

The installed Rust analyzer runs as a Cargo subcommand.

```sh
cargo dupes report
```
