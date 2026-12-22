# Changelog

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
