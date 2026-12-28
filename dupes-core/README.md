<!-- Do not edit; generated file. -->

# `dupes-core`

Build duplicate detection tools around a shared analysis engine. Language analyzers identify code units. The engine computes fingerprints and groups matches. Its `AnalysisOutcome` contains either an `AnalysisResult` or an `AnalysisError` with the failure and the analysis completed so far.

Implement `analyzer::LanguageAnalyzer` to add a parser. Use `analyze` for an existing analyzer and the `output` module to render findings. Applications can consume the typed result directly when they need to compare or filter groups.
