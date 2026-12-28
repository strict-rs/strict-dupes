## Development

Use Rust `1.100` or newer with the 2024 edition. The product workspace contains the analyzers, both frontends, and their private CLI test support. The independent `stask` workspace owns repository extensions and their tests.

```sh
just fmt
just lint
just test-all
```

Run the full workspace checks before committing. The Template pre-commit hook refreshes managed outputs. Keep the private test package on a local path so published binaries depend only on the analyzers and their runtime dependencies.
