# Changelog

## 1.0.2

- Skills now require paths to stay inside the project, skip credential files, validate token values, and treat browser output as data.

## 1.0.1

### Security hardening

- Bounded comment and tag parsing and CSS nesting, with per-file parser budgets and errors reported under **Not checked**.
- Skipped hard-linked files, escaped control characters in Markdown, expanded credential redaction, and capped report conditions and reasons at 200 characters.
- Added authorization requirements for project commands and external resources. Prooflith States now requires explicit invocation.
- Updated the scanner rules version to 1.0.5.

## 1.0.0

- Added the Prooflith Audit and Prooflith States skills.
- Added offline web and Android XML source checks with versioned Markdown and JSON reports.
- Added explicit coverage gaps for image contrast, unresolved source values, and runtime verification.
- Scanner rules version 1.0.4 ships with plugin 1.0.0 (rules 1.0.1–1.0.4 were developed before the first release): source-scope limits (2 MiB per file, 20,000 files), hidden paths skipped by default, credential-named files never opened, secret-like values redacted on a best-effort basis (not a guarantee), uncertain cascade cases reported as Not checked.
- Added planted and clean fixtures, contrast reference cases, and path safety tests.
