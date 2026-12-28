<!-- Do not edit; generated file. -->

# `dupes-treesitter`

Connect a Tree-sitter grammar to the duplicate detection pipeline. Supply a language, an extraction query, and a `NodeMapping` to `TreeSitterAnalyzer`.

The query selects the constructs to compare, while the mapping controls how the analyzer normalizes syntax. Use `CodeUnitExtractor` to inspect which parts of the parsed source become individual comparison units.
