# Changelog

## 1.0.0

- Added the Prooflith Audit and Prooflith States skills.
- Added offline web and Android XML source checks with versioned Markdown and JSON reports.
- Added explicit coverage gaps for image contrast, unresolved source values, and runtime verification.
- Scanner rules version 1.0.4 ships with plugin 1.0.0 (rules 1.0.1–1.0.4 were developed before the first release): source-scope limits (2 MiB per file, 20,000 files), hidden paths skipped by default, credential-named files never opened, secret-like values redacted on a best-effort basis (not a guarantee), uncertain cascade cases reported as Not checked.
- Added planted and clean fixtures, contrast reference cases, and path safety tests.
