<!-- Do not edit; generated file. -->

# `dupes-python`

Analyze Python source for duplicate functions and methods from Rust. `PythonAnalyzer` supplies the Python grammar, extraction rules, node mappings, and test detection used by the Tree-sitter integration.

Pass the analyzer to `dupes-core` to group similar code. The analyzer reads syntax, so inspecting a module does not require importing or running the Python program.
