# SBOM Inventory Diff

**Ayamil Defense · v0.3.0 · Python standard library · Offline**

Review what changed between two CycloneDX JSON inventories before approving a software release. The comparison reads two explicit local files; it never downloads dependencies, runs components, sends reports anywhere or modifies the inputs.

[Quick start](#quick-start) · [Read the result](#read-the-result) · [Comparison rules](#comparison-rules) · [Dependency review](#dependency-review) · [Occurrence counts and privacy](#occurrence-counts-and-privacy) · [Operator guide](docs/operator-guide.md)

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
| 0 | match | The reported identities and version sets match. Review duplicate notices. |
| 1 | different | Review added, removed and version-changed identities before approving. |
| 2 | incomplete | Fix missing, invalid, oversized or unsupported input and run again. |

## Comparison rules

- Compare top-level and nested components; exclude application metadata and dependency graph edges by default.
- Match on the declared package URL without its version. Raw qualifiers and subpaths remain part of identity. Without a package URL, match exact type, group and name.
- Use the component's explicit version or fall back to the package URL version. An absent version is JSON null.
- Preserve every distinct version for a component. Extra copies of the same identity/version are reported but do not by themselves count as drift.
- Inputs: CycloneDX JSON 1.4 through 1.7; up to 16 MiB each, 50,000 components and 32 nested levels. Reject nonregular input and final symbolic links identified by the local OS. Parent directory links are not checked.

> [!IMPORTANT]
> A match is not an authenticity claim or a security attestation. This tool does not validate the full CycloneDX schema, canonicalize ecosystem-specific package URLs, compare licenses, infer missing dependency edges, or look up vulnerabilities. Review report contents before sharing: inventory identifiers may be internal.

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

`--summary-only` removes individual identities, versions, component references and paths from successful text and JSON output, retaining comparison status, aggregate change counts, duplicate-group counts, and any requested dependency/occurrence counts. It does not alter exit codes or hide incomplete input errors. Aggregate counts can themselves be sensitive; review before sharing. Detailed output remains the default.

## Tests and maintenance

    python -m unittest discover -s tests -v
    python -m py_compile sbom_compare.py

The included CI runs the same synthetic suite on Linux and Windows. See [CHANGELOG.md](CHANGELOG.md) for version history.
