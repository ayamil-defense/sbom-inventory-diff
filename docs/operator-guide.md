# Operator guide

1. Ask the authorized build system for the exact baseline and candidate CycloneDX JSON exports, produced with equivalent settings.
2. Run the commands in the [main quick start](../README.md#quick-start). A change is an inspection signal, not an automatic approval or rejection.
3. For unexpected additions/removals, first check differing package URL availability or qualifiers and whether nested components were exported. Compare like with like.
4. For duplicates, inspect the originating generator. This tool reports exact identity/version repetitions without assuming a repeated package is unsafe.
5. Treat exit 2 as missing evidence; do not treat it as a passing comparison. Inspect input paths, encoding, JSON structure and size.
6. Keep reports local until an owner approves sharing their contents. All checked-in examples are synthetic.


## Compare declared dependency links

Use the [graph example](../README.md#dependency-review) when inventory alone cannot show how components are connected. Run with the same exporter and graph settings. In JSON, review `dependencies.changes.added` and `dependencies.changes.removed` separately from inventory drift. Changed local references do not imply changed links; changed endpoint versions can. Exit 2 means the graph input was absent, invalid, ambiguous, or over its limits (or the inventory itself failed). If the producer does not export graphs, run inventory-only explicitly and record that dependency links were not checked.


## Check reproducibility and share narrowly

Use `--occurrences` if a count change for an otherwise identical component/version is meaningful in your build process. Review unexpected changes against equivalent exporters; counts may vary if nested occurrences are represented differently. Use `--summary-only` for aggregate-only reporting and keep the detailed evidence local. Both options work together and with `--dependencies`. See the [main guide](../README.md#occurrence-counts-and-privacy) for Windows and Linux commands, report limits, and exit codes.
