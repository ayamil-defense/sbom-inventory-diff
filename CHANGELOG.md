# Changelog

## 0.13.0 — 2027-01-02

- Add opt-in aggregate inventory coverage diagnostics for both documents, including missing effective versions, identity types and duplicate occurrences; preserve existing exit status and summary privacy.

## 0.12.1 — 2027-01-01

- Reject symlink/reparse ancestry and UNC/device paths; validate pre-open and post-read size, mtime and ctime (Windows uses identity/size before opening and handle timestamps during reading). No network checking; synthetic fail-closed tests.

## 0.12.0 — 2026-12-31

- Add opt-in `--component-types` comparison of declared type occurrence histograms for shared exact identity/version pairs, particularly type changes concealed by stable PURL identity. Preserve default output and count-only privacy.

## 0.11.0

- Add opt-in explicit/PURL version-declaration evidence comparison for shared exact identity/version pairs, with occurrence variants and coverage.
- Report per-side raw-disagreement pair counts without treating unchanged raw differences as automatic drift; no decoding or network lookup.
- Preserve default behavior and count-only summary privacy; add synthetic fixtures and ten regression tests.

## 0.10.0

- Add opt-in property-name histogram drift for shared exact component identity/version pairs, including repeated/nested occurrences and coverage.
- Bound declaration counts and labels; deliberately ignore property values and do not disclose them in reports.
- Preserve default behavior and summary privacy; add synthetic fixtures and eleven targeted regression tests.

## 0.9.0

- Add opt-in external-reference type histogram review for shared identity/version pairs, including repeated and nested occurrences, reference count drift and coverage.
- Bound reference input and type labels; omit URLs and all auxiliary reference fields, without accessing any resources.
- Preserve default output and add aggregate-only summary, two synthetic fixtures and eight regression tests.

## 0.8.0

- Add opt-in declared license ID/name/expression label-set drift; compare shared identity/version pairs with occurrence counts and coverage.
- Reject malformed label shapes and bound declaration counts; ignore auxiliary license text and URLs, without resolving or interpreting expressions.
- Preserve default comparison behavior; add summary-only counts, two synthetic fixtures and eight focused regression tests.

## 0.7.0

- Add opt-in direct component containment drift with top-level promotion, reparenting and repeated edge counts.
- Keep containment separate from explicit dependency edges; preserve default CLI behavior and counts-only privacy output.
- Add two synthetic examples and eight regression tests covering nesting, depth and count limits, deterministic grouping, and privacy.

## 0.6.0

- Add opt-in supplier-name drift, coverage counts and before/after occurrence counts for shared identity/version pairs.
- Omit supplier names in summary mode; ignore contact and URL fields and preserve default CLI output.
- Add synthetic examples and eight regression tests for provider switches, attribution gaps, privacy and malformed declarations.

## 0.5.0

- Added opt-in `--scopes` review for effective declared runtime-scope histograms on shared exact identity/version pairs, including repeated and nested components.
- Follows CycloneDX's omitted-scope default (`required`); rejects malformed declarations in scope mode and preserves previous default output and statuses.
- Added count-only privacy reporting, two synthetic examples and ten focused tests for scope drift, default equivalence, duplicates, bounded inputs, exit codes and combined modes.

## 0.4.0

- Added opt-in `--hashes` comparison for same-identity/version component hash declarations, with occurrence-preserving evidence variants and coverage counts.
- Validates algorithm/digest structure and bounded row counts without reading artifacts or external links; normalizes hexadecimal case and ignores entry order.
- Added synthetic fixtures and tests for same-version drift, missing evidence, duplicate variants, malformed declarations, privacy and existing CLI behavior.
- Existing inventory, dependency, occurrence and summary-only output remains unchanged unless the new mode is selected.

## 0.3.0

- Added opt-in exact identity/version occurrence-count drift and CI exit 1 on changed counts.
- Added count-only text and JSON reports that omit component identifiers and versions, including when combined with dependency comparisons.
- Preserved default output and statuses; added seven synthetic regression tests.

## 0.2.0

- Added opt-in direct CycloneDX dependency edge comparison, resolved across renamed local references.
- Added deterministic text/JSON edge reports, strict graph input handling, and two synthetic graph fixtures.
- Preserved existing inventory-only behavior; added seven graph and CLI regression tests.

## 0.1.0
- Offline CycloneDX JSON comparison with nested inventory, raw package coordinates, and multiple versions.
- Deterministic text/JSON reports with duplicate diagnostics and CI-friendly statuses.
- Bounded file reads, parser checks, synthetic fixtures and Linux/Windows CI definition.
