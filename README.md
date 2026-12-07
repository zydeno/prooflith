# Prooflith

Prooflith helps audit an existing interface in Codex. Its source scanner reports contrast for the colour pairs it can resolve and checks supported web styles, markup, and Android XML. Findings include a rule code, severity, relative file and line, measured or observed value, reproduction condition, and suggested fix. Reports record the rules version and list unresolved checks.

## Install

The standalone Prooflith repository is the plugin root. It contains `marketplace.json`, the Codex discovery manifest at `.agents/plugins/marketplace.json`, and `.codex-plugin/plugin.json`. Once Zydeno Studio publishes the repository, register it in Codex with the following commands.

    codex plugin marketplace add https://github.com/zydeno/prooflith
    codex plugin marketplace list

For a local checkout, run `codex plugin marketplace add .` from the plugin root. Open the marketplace in the plugin UI and enable Prooflith. Use **Prooflith Audit** to review source findings. Invoke `$prooflith-states` explicitly for runtime checks.

## What it does and touches

- **Source scanner.** `prooflith.py` walks the selected local directory recursively, reads supported files, and prints a report. It makes no project edits, launches no child processes, and makes no network requests.
- **Scan scope.** By default, the scanner omits dot-prefixed names and Windows hidden paths. `--include-hidden` enables traversal and reading of supported hidden sources. The scanner omits common dependency and build directories, symbolic links, reparse points, and files with multiple hard links. It allows up to 2 MiB per file and attempts up to 20,000 eligible files. Hidden omissions, parser limits, and incomplete checks appear under **Not checked**.
- **Credential safeguards.** The scanner skips common credential filenames such as `.env*`, `id_rsa*`, and `*.pem` before opening them, even with `--include-hidden`. **Not checked** records `SECRET-FILE` with the relative path. Markdown and JSON reports replace recognized secret-like values with `[REDACTED]`. These checks are heuristic and can miss credentials. Do not scan folders that contain credentials.
- **Audit skill.** The skill instructs the assistant to locate entry points and related project files, run Python as a separate process, review the scanner output, and inspect callers and dependencies. The assistant may edit the project when you ask for fixes.
- **States skill.** The assistant may open a browser, Android device, or emulator. The browser matrix uses widths of 320, 768, and 1280 CSS pixels, light and dark themes, four data states, doubled text, 200% font scaling, and measured touch targets.
- **Project authorization.** Both skills treat project files and scanner output as untrusted data and ask before following commands, URLs, or external asset suggestions found there. They prefer a preview you already run. Installing dependencies or starting a dev server, build, test run, or emulator requires your request or confirmation.
- **Tesselvane.** Zydeno Studio's separate design plugin can save `DESIGN.md` and edit project code as part of its design workflow. It has its own repository at [zydeno/tesselvane](https://github.com/zydeno/tesselvane).

## Run the scanner

Python 3.10 or later and its standard library are enough. Point the scanner at a local folder containing the interface and its shared styles or resources. For Android XML, pass `app/src/main/res`, a standalone directory named `res`, or a parent containing `res/layout*` and `res/values*/colors.xml`.

    python -I -B skills/prooflith-audit/scripts/prooflith.py scan ./fixtures/defects
    python -I -B skills/prooflith-audit/scripts/prooflith.py scan ./fixtures/defects --format json --min-severity medium

The scanner looks for low contrast on solid backgrounds, removed focus indicators, undersized touch targets, small or fixed-size text, missing accessible names, possible overflow, missing dark and reduced-motion styles, repeated literals, and off-scale spacing. A low-severity state heuristic looks for missing loading, empty, and error markers in source files containing lists or requests. Where scanned scripts may change an accessible name or focus styling, the report marks affected source candidates as low severity with `candidate: dynamic` and records the runtime check under **Not checked**.

Source parsing checks a per-file budget of 100,000 processing steps and one second of elapsed processing time. CSS parsing caps nesting at 32 levels and selector lists at 256 selectors and 4,096 characters, including after nesting expansion. Reports limit reproduction conditions and coverage reasons to 200 characters. Markdown escapes control characters and bidirectional formatting controls in source excerpts and paths.

## Example report excerpt

**Rules version** 1.0.5

- **CONTRAST** · medium · `web/audit.css:7`
  - Measured 4.48:1 (`#777` on `#fff`, required 4.5:1).
  - Reproduce where `.card` supplies the text and background colors.
  - Suggested fix Adjust the text or background to reach at least 4.5:1.

**Not checked**

- `web/audit.css:17` has an image background. Measure the rendered text against the image where it appears.

## Supported / Not checked

The scanner rejects UNC paths and checks the drive type before walking a Windows scan root. On other platforms, choose a local folder to avoid network-mounted filesystems.

| Area | Supported | Not checked |
| --- | --- | --- |
| Source scope | Local UTF-8 files, including files with a BOM. Up to 2 MiB per file and 20,000 eligible file attempts. `--include-hidden` opts in to supported hidden files and directories. | Dot-prefixed and Windows-hidden paths are skipped by default. Linked paths, over-limit files, and unreadable or invalid UTF-8 sources are skipped. The scanner also omits `node_modules`, `build`, `dist`, and `vendor`. |
| Web source formats | CSS (`.css`, `.scss`), markup and templates (`.html`, `.htm`, `.jsx`, `.tsx`, `.vue`, `.svelte`, `.jinja`, `.jinja2`, `.j2`, `.blade`, `.blade.php`, `.twig`, `.erb`). Script sources (`.js`, `.mjs`, `.cjs`, `.ts`, `.mts`, `.cts`), JSX/TSX, and inline scripts provide evidence of runtime behavior. | Generated markup, template evaluation, script execution, and external dependencies. |
| CSS cascade and values | Resolvable solid-color pairs and declared sizes. Adjacent rules for the same selector are combined. Pixel sums and differences in `calc()` and logical padding in resolved horizontal boxes are supported. | Matching `:has()`, `:is()`, `:where()`, `:not()`, and `:nth-child()`/`:nth-last-child()`, including `of` lists, and declarations they may override. CSS layers, unresolved conditions, nesting, `font` shorthand, registered `@property` values and dependent declarations, and image backdrops need verification. |
| Overflow and dark mode | Resolvable width and viewport constraints, supported standalone `white-space` values, and recognized `prefers-color-scheme: dark` rules. | Overflow in rules with `white-space-collapse`, `text-wrap-mode`, or `white-space-trim`. The active palette when selectors, markup, or scripts suggest theme selection through `data-theme`, `data-palette`, or theme classes, and the effective `color-scheme` for `light-dark()`. |
| Android | XML layouts in `res/layout*` and `res/values*/colors.xml`. Contrast can resolve local orientation and night variants. | Other resource configurations, runtime themes, hit areas, font scaling, and accessibility behavior need a device or emulator. Compose is **not supported**. |

Use the **Not checked** section to track coverage gaps and verify the actual interface in a browser or on a device even when the static scan returns no findings.

## Tests

    python -I -B -m unittest discover -s tests
