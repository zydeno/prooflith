# Review scenarios — Prooflith

Test project: `fixtures/` in this repository. No account or login is needed.

1. **Defective web and Android source.** Run `python -I -B skills/prooflith-audit/scripts/prooflith.py scan fixtures/defects`. Expected: findings across contrast, focus, touch targets, text size, labels, overflow, dark mode and motion, each with file and line, a measurement or source observation, reproduction conditions and a "Not checked" section.
2. **Clean source.** Run the same command on `fixtures/clean`. Expected: no findings; the "Not checked" section still lists what needs a browser or device.
3. **Hidden and secret files.** Run it on `fixtures/source-scope`. Expected: hidden files are skipped by default and listed under "Not checked"; `--include-hidden` adds them; files named like credentials are never read.

Limits: static analysis of source only; Compose is not supported; rendering, real tap areas and runtime states need a browser or device.
