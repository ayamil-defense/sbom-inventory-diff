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

## Review same-version artifact evidence

Run the [hash evidence example](../README.md#hash-evidence-review) with `--hashes` for baseline/candidate comparisons in which the same package version should declare consistent artifact digests. Review `hashes.count`, then examine the affected identity/version pairs and their before/after hash-set variants. In a repeated-component inventory, each count is the number of occurrences with that exact set; a missing declaration is an empty set.

- A common identity/version containing different digest values, newly present/absent declarations, or redistributed hash-set counts warrants build-system investigation. It does not establish compromise.
- `covered_pairs` counts shared pairs with hash evidence on either side; zero coverage is no evidence, not verified integrity. A pair with partial coverage does not imply all occurrences are covered.
- Verify actual artifact bytes/provenance independently using trusted release material; do not rely on a matching declared hash alone. Use equivalent generator settings and artifact/platform scope.
- Combine with `--dependencies --occurrences --summary-only --format json` for an aggregate review suitable for a CI gate. Keep detailed reports private: digests can identify the artifacts in use.

## Review declared runtime scope

Use the [scope example](../README.md#component-scope-review) to detect changes in how the BOM categorizes unchanged packages. An identity/version shifting from excluded or optional to required is a signal for build review, not evidence that it became reachable. Confirm the exporter's scope inputs and the actual deployment configuration. Missing scope is treated as required under the CycloneDX default; repeated components retain three per-scope counts. Scope count changes may overlap with `--occurrences`; do not add metrics from the two modes. The additional mode compares only shared exact pairs, not newly added or removed versions, and excludes application metadata and services. Exit 2 means the selected comparison is incomplete; do not treat it as a match. Use `--scopes --summary-only` to report only aggregate changed and shared-pair counts.

## Review declared supplier names

Run the [synthetic supplier comparison](../README.md#supplier-declaration-review) to detect supplier naming changes for unchanged package identity/version pairs. Use consistent exporter settings, then verify whether the change reflects an intended supplier switch or just an export difference. Missing and unnamed suppliers are both unattributed. Contacts and URLs are ignored, and no supplier is contacted. Treat detailed names as private inventory evidence. For status sharing, use `--suppliers --summary-only`; report coverage alongside change count so zero evidence is not mistaken for confirmed stability.

## Review direct containment declarations

Use [containment examples](../README.md#containment-review) to detect declared package moves or changed child counts. A null parent represents the top-level component array. This is not a dependency graph, and duplicate parent identities/versions are aggregated rather than instance-tracked. Verify packaging/exporter settings separately; use `--containment --summary-only` if the relationships would disclose internal package structure. Version changes may also create added or removed relationships, so avoid summing categories across modes.

## Review declared license labels

Use the [license declaration fixture](../README.md#license-declaration-review) to detect exact ID, name and expression label-set changes for unchanged component identity/version pairs. This is metadata drift evidence, not a compliance check. Auxiliary license text and URLs are ignored. Check coverage and distinguish a missing label from a declared label; repeated components retain counts by exact label set. For private reporting use `--licenses --summary-only`; never infer legal rights or obligations from a match.

## Review external-reference declarations by type

Run the [reference-type fixture](../README.md#external-reference-type-review) to detect changes in declared external-reference counts by label for otherwise shared component identity/version pairs. Missing declarations are not proof of missing artifacts. URLs and all other reference fields are ignored; no network resources are visited. Confirm unexpected changes by inspecting trusted build metadata, and use `--reference-types --summary-only` to avoid sharing component identities or type labels.

## Compare property-name declarations

Use `--property-names` on equivalent exporter snapshots to review the disappearance or addition of component metadata labels. Detailed results retain exact names and histogram counts for shared identity/version pairs; names may be internal, so use `--summary-only` before sharing. Property values are ignored deliberately, including value-only changes. Fix malformed name declarations if exit 2; a zero-coverage match provides no property-name evidence. Confirm changes against your approved source metadata; this is not security or provenance attestation.

## Compare explicit and embedded version evidence

Use `--version-evidence` to detect drift in the raw embedded PURL and explicit version declarations for shared identity/version pairs. Check the raw disagreement diagnostics even on exit 0. Raw strings are intentionally not percent-decoded or normalized; different raw spellings can be equivalent, so reconcile against trusted build metadata. `--summary-only` hides declaration strings while retaining counts. This is release review evidence, not a provenance claim.

### Component type comparison

Add `--component-types` to the normal command to compare exact declared type occurrence counts for shared identity/version pairs. Use `--summary-only` for count-only output. This is not an independent classification or authenticity check.


## Inventory coverage diagnostics

Use `--inventory-coverage` to compare aggregate identity and effective-version coverage for both documents:

    python3 sbom_compare.py examples/before.json examples/after.json --inventory-coverage --summary-only --format json

The per-side counts include total component occurrences, distinct identities, distinct identity/version pairs, PURL versus fallback-coordinate occurrences, missing effective versions, PURL occurrences missing a version, and duplicate occurrences beyond the first per identity/version pair. Nested components count; application metadata is excluded. Explicit versions and PURL-derived versions follow existing identity rules. Counts are available in both text and JSON and do not disclose identifiers. This is informative only: it does not change exit status, assert full SBOM schema validity or prove completeness. A match with missing version evidence still needs review. Existing report shapes are unchanged unless requested.
