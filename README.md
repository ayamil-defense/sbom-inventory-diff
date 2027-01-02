# SBOM Inventory Diff

**Ayamil Defense · v0.13.0 · Python standard library · Offline**

Review what changed between two CycloneDX JSON inventories before approving a software release. The comparison reads two explicit local files; it never downloads dependencies, runs components, sends reports anywhere or modifies the inputs.

[Quick start](#quick-start) · [Read the result](#read-the-result) · [Comparison rules](#comparison-rules) · [Dependency review](#dependency-review) · [Hash evidence review](#hash-evidence-review) · [Component scope review](#component-scope-review) · [Supplier declaration review](#supplier-declaration-review) · [Containment review](#containment-review) · [License declaration review](#license-declaration-review) · [External-reference type review](#external-reference-type-review) · [Property-name review](#property-name-review) · [Version evidence review](#version-evidence-review) · [Occurrence counts and privacy](#occurrence-counts-and-privacy) · [Operator guide](docs/operator-guide.md)


Input paths must use ordinary local parent directories and ordinary files, not symlinks or Windows reparse points. The tool compares pre-open file identity/size on all platforms, opening-time modification/change times on POSIX, and opened-handle metadata during reading on all platforms; this cannot guarantee a coherent snapshot against concurrent swaps.

## Quick start

1. Get two CycloneDX JSON files from your approved build process: a trusted baseline and the new release inventory. Use the same generator and options for both.
2. Clone or download this repository. With Python 3.10+ installed, open a terminal in the project directory. No package installation is required.
3. Try the included synthetic example, then substitute your two paths. Keep quotes around paths containing spaces.

Linux / macOS:

    python3 sbom_compare.py examples/before.json examples/after.json
    python3 sbom_compare.py "baseline SBOM.json" "release SBOM.json" --format json

Windows PowerShell:

    py -3 sbom_compare.py examples/before.json examples/after.json
    py -3 sbom_compare.py "baseline SBOM.json" "release SBOM.json" --format json
    $LASTEXITCODE

## Read the result

The included example adds the fresh adapter, removes the retired adapter and changes the widget's version. JSON reports include a schema number, status, change counts, before/after version lists, and duplicate records. Sorting is deterministic.

| Exit | Status | What to do |
| --- | --- | --- |
| 0 | match | The selected comparisons match. Review duplicate notices and coverage. |
| 1 | different | Review inventory and selected evidence changes before approving. |
| 2 | incomplete | Fix missing, invalid, oversized or unsupported input and run again. |

## Comparison rules

- Compare top-level and nested components; exclude application metadata and dependency graph edges by default.
- Match on the declared package URL without its version. Raw qualifiers and subpaths remain part of identity. Without a package URL, match exact type, group and name.
- Use the component's explicit version or fall back to the package URL version. An absent version is JSON null.
- Preserve every distinct version for a component. Extra copies of the same identity/version are reported but do not by themselves count as drift.
- Inputs: CycloneDX JSON 1.4 through 1.7; up to 16 MiB each, 50,000 components and 32 nested levels. Reject nonregular input and final symbolic links identified by the local OS. Parent directory links are not checked.

> [!IMPORTANT]
> A match is not an authenticity claim or a security attestation. This tool does not validate the full CycloneDX schema, canonicalize ecosystem-specific package URLs, verify artifact bytes or signatures, evaluate license validity, obligations or compliance, infer missing dependency edges, or look up vulnerabilities. Review report contents before sharing: inventory identifiers may be internal.

## Dependency review

Use `--dependencies` to detect removed or added direct `dependsOn` edges even when the inventory did not change. This is opt-in; existing inventory-only commands keep their output and exit-code behavior.

```bash
python3 sbom_compare.py examples/graph-before.json examples/graph-after.json --dependencies
```

```powershell
py -3 sbom_compare.py examples/graph-before.json examples/graph-after.json --dependencies --format json
$LASTEXITCODE
```

The synthetic example reports one removed edge (`adapter` → `core`), zero inventory changes, and exit 1. Changing only the document-local `bom-ref` labels does not count as drift. Endpoints are compared by component identity and version; an endpoint version change can therefore appear as an edge removed and added. JSON reports add a `dependencies` object only in this mode.

Both files must supply an explicit `dependencies` array; an empty array is valid. References must resolve unambiguously to a listed component (including nested components) or the optional metadata root. Duplicate declarations or edges, missing graph data, unresolved references and more than 100,000 declared edges per file return exit 2 rather than a misleading match. This compares only declared direct `dependsOn` edges; it does not infer missing edges or interpret `provides`, services, external BOM references, or transitive reachability. A match does not establish graph completeness.

## Hash evidence review

Use `--hashes` to flag a change in the hashes declared for a component **at the same exact identity and version**. This catches an important review case that ordinary inventory comparison misses: two builds declare the same package version but different artifact digests, or one build stops reporting a digest. A changed declaration is a review signal, not proof of tampering.

Linux / macOS:

    python3 sbom_compare.py examples/hashes-before.json examples/hashes-after.json --hashes --format json
    python3 sbom_compare.py baseline.json candidate.json --hashes --summary-only

Windows PowerShell:

    py -3 sbom_compare.py examples/hashes-before.json examples/hashes-after.json --hashes --format json
    $LASTEXITCODE

This synthetic example reports one changed pair, zero inventory changes and exit 1. Without the option it reports match, preserving existing workflows. JSON adds a `hashes` object:

```json
{"count": 1, "shared_pairs": 1, "covered_pairs": 1}
```

The fields count changed exact identity/version pairs, pairs found in both documents and shared pairs with at least one declared digest in **either** document. Detailed output additionally lists `changes`, with `before_variants` and `after_variants` showing each distinct reported hash set and its component occurrence count. An empty hash set means the occurrence did not declare any hashes. An unchanged comparison with zero covered pairs has **no hash evidence**, not verified integrity. Coverage does not indicate that every occurrence or both sides supplied a digest.

- Scope: component `hashes` arrays on ordinary and nested components; application metadata, external-reference hashes and changed-version pairs are excluded from this additional comparison. Added/removed identities and version-set changes remain visible in inventory results.
- Hash row order and hexadecimal case do not matter. Identical digest entries within a component are collapsed; distinct digest sets on repeated components remain separately counted. Missing and empty arrays are equivalent. Occurrence drift is also visible here when at least one occurrence of a shared pair declares a hash; use `--occurrences` for every count change.
- Validates exact algorithm names and hexadecimal lengths, using fixed algorithm-specific lengths except BLAKE3 (variable output sizes permitted by the [CycloneDX schema](https://cyclonedx.org/docs/1.7/json/)). Streebog is recognized only for 1.7. At most 100,000 hash rows per file; invalid hash declarations yield exit 2 in this mode, even on unshared components. Older commands do not validate hash declarations.
- This compares declarations only. Different platforms, artifact choices and exporter settings may legitimately report different hashes. It computes no hashes of artifacts, verifies no signature or provenance, and treats MD5/SHA-1 as legacy declarations, not strong verification.

## Component scope review

Use `--scopes` to compare the BOM's declared runtime role for each unchanged identity/version pair. For example, a library previously listed as test-only (`excluded`) may now be declared `required`, even though its version and the direct dependency graph remained unchanged. That change deserves review before a release.

Linux / macOS:

    python3 sbom_compare.py examples/scopes-before.json examples/scopes-after.json --scopes --format json
    python3 sbom_compare.py baseline.json candidate.json --scopes --summary-only

Windows PowerShell:

    py -3 sbom_compare.py examples/scopes-before.json examples/scopes-after.json --scopes --format json
    $LASTEXITCODE

The synthetic example reports one changed shared pair, zero ordinary inventory changes and exit 1. Without `--scopes` the same pair matches, preserving existing commands.

| Effective scope | Meaning of the declaration |
| --- | --- |
| required | Runtime-required component; also the default when the field is omitted. |
| optional | Component declared optional for runtime. |
| excluded | Component documented for non-runtime purposes. |

The accepted values and default follow the official CycloneDX JSON schemas [1.4](https://cyclonedx.org/schema/bom-1.4.schema.json), [1.5](https://cyclonedx.org/schema/bom-1.5.schema.json), [1.6](https://cyclonedx.org/schema/bom-1.6.schema.json) and [1.7](https://cyclonedx.org/schema/bom-1.7.schema.json). Explicit null, incorrect case, unknown values and other non-string declarations return exit 2 when this mode is enabled, including on components present on only one side.

The JSON `scopes` object contains `count` (changed shared identity/version pairs), `shared_pairs` (total exact pairs present on both sides) and `changes` with each pair's identity, version and three before/after scope counts. In `--summary-only`, only the first two aggregate counts are included. Missing scope and explicit `required` compare equal; reordered components are also equivalent. Repeated components are counted rather than merged, so a changed scope distribution (including count changes in the same scope) is visible. Totals overlap with `--occurrences`; don't add them together.

This additional comparison covers top-level and nested components under the normal bounded input rules. Root application metadata, service records and pairs whose versions do not overlap are excluded; additions, removals and version-set changes still appear in the ordinary inventory report. Zero shared pairs means no like-for-like scope comparison is possible. The tool reports declarations, not actual installation state or runtime reachability. Confirm any unexpected scope change with the approved build system; a match is not proof of deployment behavior.

## Supplier declaration review

Use `--suppliers` to flag changes in the declared supplier names of otherwise unchanged component identity/version pairs:

```sh
python3 sbom_compare.py examples/suppliers-before.json examples/suppliers-after.json --suppliers --format json
```

```powershell
py -3 sbom_compare.py examples/suppliers-before.json examples/suppliers-after.json --suppliers --summary-only
```

The synthetic comparison exits 1 because the declared name changed; without the flag it exits 0. A malformed supplier object or invalid declared name exits 2 in the selected mode. Names are compared exactly, with no case or alias normalization. Omitted supplier or name means **unattributed** (`null` in detailed JSON); it is not evidence that a supplier is absent.

The `suppliers` report shows `count` (changed pairs), `shared_pairs` (pairs present in both files), `covered_pairs` (shared pairs with at least one named supplier in either file), and `changes` (the before/after name counts for each affected pair). Repeated and nested occurrences count separately. Root metadata, services, supplier contacts and URLs are not compared. With `--summary-only`, only the three aggregate counts are included.

This flags changes in **reported names**, not verified supplier identity, corporate ownership, artifact provenance, or authenticity. Changes in exporter metadata or spelling can produce differences. Counts can overlap with occurrence changes and should not be summed.

## Containment review

Use `--containment` to examine direct nesting in the component inventory. A component can move between declared containers without changing its own version or any explicit dependency edge. This can indicate an exporter or packaging change worth reviewing.

```sh
python3 sbom_compare.py examples/containment-before.json examples/containment-after.json --containment --format json
```

```powershell
py -3 sbom_compare.py examples/containment-before.json examples/containment-after.json --containment --summary-only
```

The synthetic pair has unchanged ordinary inventory but exit 1 in containment mode: one added and one removed relationship. Without the option it exits 0. The `containment` report has `counts` and `changes`, each grouped into `added`, `removed`, and `count_changed`. Detailed rows show exact parent and child identities/versions, and before/after occurrence counts. A `null` parent means a top-level occurrence, not an application identity. Summary mode omits the rows.

Only the declared `components` tree is compared, with the normal component count and depth limits. The tool does not follow references, infer transitive containment, compare root metadata or services, or identify individual repeated instances of the same parent identity/version. Their direct edges are aggregated. A version change can also produce relationship additions/removals; counts overlap with other modes and should not be summed. A declaration is not proof of physical packaging or dependency reachability. Use `--dependencies` separately for explicit dependency evidence.

## License declaration review

Use `--licenses` to flag differences in declared license evidence for shared exact component identity/version pairs, even when the ordinary inventory matches:

```sh
python3 sbom_compare.py examples/licenses-before.json examples/licenses-after.json --licenses --format json
```

```powershell
py -3 sbom_compare.py examples/licenses-before.json examples/licenses-after.json --licenses --summary-only
```

The fixture changes an individual license ID into an expression. Exit 1 reports the declaration change; without the flag exit 0 reports matching inventories. Malformed selected declaration labels or an excessive declaration count yield exit 2.

The mode compares exact labels classified as `id`, `name`, or `expression`; it does not interpret, normalize, resolve or validate SPDX IDs or expressions against a catalog. Each component occurrence contributes one set of labels. Entry order and repeated exact labels within an occurrence are ignored. A missing or empty declaration contributes an empty set and is not evidence of absence of licensing obligations. Auxiliary statement text, URLs, evidence metadata, and attribution/acknowledgement fields are ignored. No references are dereferenced.

The `licenses` object contains `count` (changed pairs), `shared_pairs` (total pairs on both sides), `covered_pairs` (shared pairs with declarations on either side), and `changes` with counts of each exact before/after label-set variant. Summary output retains the three aggregate counts only. This comparison covers nested and repeated components, up to 100,000 declaration entries per input in the existing byte/depth limits, with labels bounded to 1,024 characters. It excludes root application metadata, services and nonshared versions. Counts may overlap with occurrence differences; do not sum them.

A label match does not establish license validity, actual rights, obligations, or compliance. Review unexpectedly changed declarations against your trusted build and approved license evidence.

## External-reference type review

Use `--reference-types` to flag changes in the kinds and counts of external references declared for otherwise unchanged component identity/version pairs. For example, a candidate inventory may stop declaring documentation or build evidence that the baseline declared.

```sh
python3 sbom_compare.py examples/reference-types-before.json examples/reference-types-after.json --reference-types --format json
```

```powershell
py -3 sbom_compare.py examples/reference-types-before.json examples/reference-types-after.json --reference-types --summary-only
```

The synthetic fixture loses one documentation reference declaration while retaining the same component version. It exits 1 in reference-type mode and 0 by default. A malformed array, entry, or missing/invalid type label yields exit 2 when the mode is selected.

Each occurrence contributes a histogram of exact case-sensitive type labels. Ordering is ignored, repeated labels count separately, and missing or empty declarations produce an empty histogram. The `reference_types` report includes `count`, `shared_pairs`, `covered_pairs` (shared pairs with any declared reference type on either side), and before/after histogram variants with occurrence counts. Summary-only mode retains just those three aggregate counts. Coverage is bounded by existing byte/component/depth limits plus a maximum of 100,000 reference entries per input and 1,024 characters per type label.

This is intentionally a **declared-type-only** comparison. It ignores reference URLs, comments, hashes and other fields, does not validate labels against an enumeration, does not test resource availability or evidence validity, and never retrieves links or inspects their contents. A URL-only change is not detected. Nested components are included; root application metadata, services and unmatched versions are excluded. A matching report does not establish authenticity or provenance. Use equivalent exporter settings, confirm actual evidence separately using trusted material, and do not add counts across overlapping modes.

## Property-name review

Use `--property-names` to flag changes in the types of build or inventory metadata *labels* attached to shared exact identity/version pairs. For instance, if a previously declared review-state property disappears from the candidate BOM, the ordinary inventory may still match. Review the exporter and source evidence instead of assuming the property was removed by an attack.

Linux / macOS:

    python3 sbom_compare.py examples/property-names-before.json examples/property-names-after.json --property-names --format json

Windows PowerShell:

    py -3 sbom_compare.py examples/property-names-before.json examples/property-names-after.json --property-names --summary-only
    $LASTEXITCODE

The synthetic example exits 1 in this mode and 0 by default. Every occurrence contributes a sorted histogram of exact case-sensitive property names; duplicates and repeated/nested component occurrences count separately. Missing and empty arrays are equivalent. A malformed array, entry, or missing/invalid name yields exit 2 when selected, including on unshared components. Names must satisfy the existing nonblank bounded-label requirements, and each document may contain up to 100,000 declared property entries within the existing input byte/depth limits.

The JSON `property_names` object contains `count`, `shared_pairs`, `covered_pairs` (shared pairs with property names on either side), and `changes` with each pair's before/after name histogram variants and occurrence counts. Summary mode retains only aggregate counts. **Property values are deliberately neither compared nor validated by this mode and never appear in the added report.** A value-only change is not detected. No inference about security, compliance or provenance is made. Other fields, root metadata, services and nonshared versions are excluded. Do not add overlapping report counts. Names themselves can be sensitive; prefer summary mode before sharing.

## Version evidence review

Use `--version-evidence` when the explicit component `version` takes precedence over an embedded PURL version in the normal inventory comparison. A candidate can change or lose one version declaration without changing the effective inventory identity/version.

Linux / macOS:

    python3 sbom_compare.py examples/version-evidence-before.json examples/version-evidence-after.json --version-evidence --format json

Windows PowerShell:

    py -3 sbom_compare.py examples/version-evidence-before.json examples/version-evidence-after.json --version-evidence --summary-only
    $LASTEXITCODE

The synthetic example reports one shared pair's version evidence changed, zero ordinary inventory changes, and exit 1. Without the flag it exits 0. Each repeated or nested occurrence contributes its exact explicit version (or null) and raw embedded PURL version (or null). PURL qualifiers and subpaths are not treated as version declarations. Order does not matter, but occurrence counts of distinct declaration pairs do.

The `version_evidence` object contains `count`, `shared_pairs`, `covered_pairs` (pairs with any declaration on either side), `raw_disagreement_pairs` (before/after counts of shared pairs where at least one occurrence has both declarations with unequal raw strings) and `changes` with before/after declaration variants and counts. Summary mode retains only aggregate fields; no declaration strings or identities. A matching inventory that has identical unequal raw strings on both sides still exits 0, but the diagnostic counts remain visible.

**Evidence is compared as exact raw text.** This does not percent-decode PURL versions, canonicalize equivalent ecosystem spellings, validate provenance, query registries or decide whether a raw difference is a semantic contradiction. Reconcile unexpected differences against the trusted build metadata. Versions that do not overlap still appear in the ordinary inventory; root metadata and services are excluded. No version declarations on either side means the pair is uncovered. Use equivalent exporters and do not sum overlapping change totals. Detailed reports may contain sensitive version strings.

## Occurrence counts and privacy

By default, repeated copies of an identical component and version remain a diagnostic rather than a failure. For a reproducibility check that treats a change in the number of occurrences as drift, add `--occurrences`. It reports changed identity/version pairs, including additions and removals (a missing pair has count 0). Do not sum this count with the inventory change totals: these are overlapping views of the same comparison.

```bash
python3 sbom_compare.py baseline.json candidate.json --occurrences --dependencies --format json
python3 sbom_compare.py baseline.json candidate.json --occurrences --summary-only
```

```powershell
py -3 sbom_compare.py baseline.json candidate.json --occurrences --summary-only --format json
$LASTEXITCODE
```

`--summary-only` removes individual identities, versions, component references and paths from successful text and JSON output, retaining comparison status, aggregate change counts, duplicate-group counts, and any requested dependency/occurrence/hash evidence/scope/supplier/containment/license/reference-type/property-name/version-evidence counts. It also suppresses individual digest values, algorithms and per-component scope distributions. It does not alter exit codes or hide incomplete input errors. Aggregate counts can themselves be sensitive; review before sharing. Detailed output remains the default.

## Tests and maintenance

    python -m unittest discover -s tests -v
    python -m py_compile sbom_compare.py

The included CI runs the same synthetic suite on Linux and Windows. See [CHANGELOG.md](CHANGELOG.md) for version history.


## Component type evidence review

Add `--component-types` when type labels matter to your inventory review. For shared exact identity/version pairs, it compares declared component type occurrence counts, accounting for nested and duplicate rows. A PURL-based identity can remain stable when its declared component type changes. Coordinate-based identities already include type, so a changed type there can appear as an addition/removal instead. Combined with `--summary-only`, only change and shared-pair counts are emitted. This compares declarations, not schema validation, classification accuracy or component authenticity.


## Inventory coverage diagnostics

Use `--inventory-coverage` to compare aggregate identity and effective-version coverage for both documents:

    python3 sbom_compare.py examples/before.json examples/after.json --inventory-coverage --summary-only --format json

The per-side counts include total component occurrences, distinct identities, distinct identity/version pairs, PURL versus fallback-coordinate occurrences, missing effective versions, PURL occurrences missing a version, and duplicate occurrences beyond the first per identity/version pair. Nested components count; application metadata is excluded. Explicit versions and PURL-derived versions follow existing identity rules. Counts are available in both text and JSON and do not disclose identifiers. This is informative only: it does not change exit status, assert full SBOM schema validity or prove completeness. A match with missing version evidence still needs review. Existing report shapes are unchanged unless requested.
