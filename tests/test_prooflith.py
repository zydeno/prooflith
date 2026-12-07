from contextlib import redirect_stdout, redirect_stderr
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "skills" / "prooflith-audit" / "scripts" / "prooflith.py"
SPEC = importlib.util.spec_from_file_location("prooflith", SCRIPT)
prooflith = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = prooflith
old_setting = sys.dont_write_bytecode
try:
    sys.dont_write_bytecode = True
    SPEC.loader.exec_module(prooflith)
finally:
    sys.dont_write_bytecode = old_setting
FIXTURES = ROOT / "fixtures"
EXPECTED = json.loads((FIXTURES / "EXPECTED.json").read_text(encoding="utf-8"))
KEYS = ("code", "severity", "file", "line", "measured")


class FixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.defects = prooflith.scan(FIXTURES / "defects")
        cls.clean = prooflith.scan(FIXTURES / "clean")

    def test_exact_planted_findings(self):
        rows = [[item[key] for key in KEYS] for item in self.defects["findings"]]
        self.assertEqual(rows, EXPECTED["defects"])
        self.assertEqual(self.defects["rules_version"], EXPECTED["rules_version"])
        self.assertEqual({row[0] for row in rows},
                         {"ALT", "CONTRAST", "DARK", "FOCUS", "FONT", "LABEL", "MOTION",
                          "OVERFLOW", "STATES", "TOKENS", "TOUCH"})
        for item in self.defects["findings"]:
            self.assertTrue(item["condition"] and item["suggestion"])
        heuristic = [item["code"] for item in self.defects["findings"] if item.get("heuristic")]
        self.assertEqual(heuristic, ["STATES"])

    def test_clean_fixture(self):
        self.assertEqual(self.clean["findings"], EXPECTED["clean"])

    def test_visually_hidden_is_not_overflow(self):
        overflow_lines = {(item["file"], item["line"]) for item in self.defects["findings"]
                          if item["code"] == "OVERFLOW"}
        self.assertEqual(overflow_lines, {("web/audit.css", 9), ("web/audit.css", 14)})

    def test_image_is_explicitly_not_checked(self):
        expected = EXPECTED["image_not_checked"]
        skips = [item for item in self.defects["not_checked"]
                 if all(item.get(key) == value for key, value in expected.items())]
        self.assertEqual(len(skips), 1)
        self.assertIn("image", skips[0]["reason"])

    def test_cli_json_and_min_severity(self):
        output = io.StringIO()
        with redirect_stdout(output):
            result = prooflith.main(["scan", str(FIXTURES / "defects"), "--format", "json", "--min-severity", "high"])
        report = json.loads(output.getvalue())
        self.assertEqual(result, 0)
        self.assertEqual([item["severity"] for item in report["findings"]], ["high", "high"])
        self.assertEqual(report["not_checked"], self.defects["not_checked"])

    def test_cli_markdown(self):
        output = io.StringIO()
        with redirect_stdout(output):
            prooflith.main(["scan", str(FIXTURES / "defects")])
        rendered = output.getvalue()
        self.assertIn("## Not checked", rendered)
        self.assertIn("web/audit.css:7", rendered)
        self.assertIn("4.48:1", rendered)


class SecretProtectionTests(unittest.TestCase):
    def test_secret_filenames_never_open(self):
        names = (
            ".env", ".ENV.test.css", "id_rsa", "id_rsa.pub", "id_ed25519.css",
            "tls.pem", "tls.KEY", "cert.p12", "cert.pfx", "app.jks", "app.keystore",
            "credentials.ts", "secrets.css", "vault.kdbx", "keystore.properties",
            "local.properties", "google-services.json",
        )
        with tempfile.TemporaryDirectory(dir=ROOT / "tests") as directory:
            root = Path(directory)
            nested = root / "nested"
            nested.mkdir()
            for name in names:
                (nested / name).write_text("synthetic credential contents", encoding="utf-8")
            visible = nested / "visible.css"
            visible.write_text(".card { color: #777; background: #fff }", encoding="utf-8")

            open_path = Path.open
            opened = []

            def track_open(path, *args, **kwargs):
                opened.append(path)
                return open_path(path, *args, **kwargs)

            with patch.object(Path, "open", track_open):
                for include_hidden in (False, True):
                    with self.subTest(include_hidden=include_hidden):
                        opened.clear()
                        report = prooflith.scan(root, include_hidden=include_hidden)
                        self.assertEqual(opened, [visible])
                        self.assertEqual(report["files_scanned"], 1)
                        self.assertEqual(
                            {item["file"] for item in report["not_checked"] if item["code"] == "SECRET-FILE"},
                            {f"nested/{name}" for name in names},
                        )
                opened.clear()
                with self.assertRaisesRegex(ValueError, "credential file"):
                    prooflith.read_source(root, nested / ".env", include_hidden=True)
                self.assertEqual(opened, [])

    def test_redact_recognized_formats(self):
        suffix = "synthetic_0123456789_abcd"
        samples = {
            "aws": "AKIA" + "0" * 16,
            "openai": "sk-" + suffix,
            "github_personal": "ghp_" + suffix,
            "github_oauth": "gho_" + suffix,
            "github_fine_grained": "github_pat_" + suffix,
            "google": "AIza" + "0" * 35,
            "pem_header": "-----BEGIN OPENSSH PRIVATE KEY-----",
            "pem_block": "-----BEGIN RSA PRIVATE KEY-----\nU3ludGhldGljVGVzdERhdGE=\n-----END RSA PRIVATE KEY-----",
            "pem_fragment": "-----BEGIN PRIVATE KEY-----\nU3ludGhldGljVGVzdERhdGE=",
            "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.synthetic_signature",
        }
        samples.update({f"slack_{kind}": f"xox{kind}-0000-synthetic-token" for kind in "baprs"})
        for kind, token in samples.items():
            with self.subTest(kind=kind):
                self.assertEqual(prooflith.redact(f"before <{token}> after"), "before <[REDACTED]> after")

    def test_redact_named_values_at_threshold(self):
        value = "synthetic-000000"
        for label in ("key", "token", "secret", "password", "passwd", "apiKey", "API_KEY", "api-key",
                      "Authorization", "AWS_SECRET_ACCESS_KEY"):
            with self.subTest(label=label):
                self.assertEqual(prooflith.redact(f"{label}={value}"), f"{label}=[REDACTED]")
                self.assertEqual(prooflith.redact(f"{label}={value[:-1]}"), f"{label}={value[:-1]}")
        self.assertEqual(prooflith.redact('"api_key": "synthetic with spaces"'), '"api_key": "[REDACTED]"')
        self.assertEqual(prooflith.redact(f"Authorization: Bearer {value}"), "Authorization: Bearer [REDACTED]")

    def test_cli_redacts_measured_context_path_and_skip_reason(self):
        planted = "sk-" + "synthetic-test-value-012345"
        value = "synthetic-opaque-value-012345"
        selector = f'[data-token="{value}"]'
        css = (f"{selector} {{ animation: {planted} 300ms linear }}\n"
               f"{selector} {{ color: #777; background: url(image.png) }}")
        with tempfile.TemporaryDirectory(dir=ROOT / "tests") as directory:
            source = Path(directory) / f"style-{planted}.css"
            source.write_text(css, encoding="utf-8")
            for output_format in ("md", "json"):
                with self.subTest(output_format=output_format):
                    output = io.StringIO()
                    with redirect_stdout(output):
                        self.assertEqual(prooflith.main(["scan", directory, "--format", output_format]), 0)
                    rendered = output.getvalue()
                    self.assertIn("style-[REDACTED].css", rendered)
                    self.assertIn("animation: [REDACTED] 300ms linear", rendered)
                    self.assertNotIn(planted, rendered)
                    self.assertNotIn(value, rendered)
                    masked_selector = '[data-token="[REDACTED]"]'
                    if output_format == "json":
                        report = json.loads(rendered)
                        motion = next(item for item in report["findings"] if item["code"] == "MOTION")
                        backdrop = next(item for item in report["not_checked"]
                                        if "Measure the rendered backdrop" in item["reason"])
                        self.assertIn(masked_selector, motion["condition"])
                        self.assertIn(masked_selector, backdrop["reason"])
                    else:
                        self.assertIn(masked_selector, rendered)

    def test_colors_numbers_and_fixtures_remain_visible(self):
        ordinary = "#777 #FF777777 rgb(10 20 30) 4.48:1 12sp 1234567890123456 font-size: 16px"
        self.assertEqual(prooflith.redact(ordinary), ordinary)
        for fixture in ("clean", "defects", "android-roots", "source-scope"):
            with self.subTest(fixture=fixture):
                report = prooflith.scan(FIXTURES / fixture, include_hidden=True)
                self.assertNotIn("[REDACTED]", json.dumps(report))
                self.assertNotIn("[REDACTED]", prooflith.markdown(report))


class ContrastTests(unittest.TestCase):
    def test_wcag_references(self):
        self.assertEqual(prooflith.contrast_ratio("#000", "#fff"), 21.0)
        self.assertAlmostEqual(prooflith.contrast_ratio("#777", "#fff"), 4.48, places=2)
        self.assertLess(prooflith.contrast_ratio("#777", "#fff"), 4.5)

    def test_alpha_and_unknown_backing(self):
        self.assertAlmostEqual(prooflith.contrast_ratio("rgba(0, 0, 0, 0.5)", "#fff"), 3.98, places=2)
        self.assertEqual(prooflith.contrast_ratio("transparent", "#fff"), 1.0)
        self.assertIsNone(prooflith.contrast_ratio("#000", "#fffc"))
        self.assertEqual(prooflith.color("#80000000", android=True), prooflith.color("#00000080"))
        self.assertAlmostEqual(prooflith.contrast_ratio("hsl(0deg 0% 50% / 100%)", "#fff"), 3.98, places=2)

    def test_dark_token_variant_is_measured_independently(self):
        source = prooflith.Source("theme.css", """
:root { --ink: #000; --paper: #fff; }
@media (prefers-color-scheme: dark) {
  :root { --ink: #777; --paper: #fff; }
}
.card { color: var(--ink); background: var(--paper); }
.hero { background: url(hero.jpg); }
""")
        report = prooflith.Report()
        prooflith.inspect_web(prooflith.source_styles(source), [], report)
        self.assertEqual([(item["code"], item["line"]) for item in report.findings], [("CONTRAST", 6)])
        self.assertIn("dark tokens", report.findings[0]["condition"])
        self.assertTrue(any(item.get("line") == 7 and "image" in item["reason"] for item in report.not_checked))


class CssTests(unittest.TestCase):
    def test_unrelated_focus_and_motion_rules_leave_findings(self):
        source = prooflith.Source("theme.css", """
.action { outline: 0; box-shadow: 0 1px 2px; }
.different:focus-visible { outline: 2px solid currentColor; }
.spinner { animation: spin 300ms linear; }
@media (prefers-reduced-motion: reduce) {
  .different { animation: none; }
}
""")
        report = prooflith.Report()
        prooflith.inspect_web(prooflith.source_styles(source), [], report)
        self.assertEqual([(item["code"], item["line"]) for item in report.findings], [("FOCUS", 2), ("MOTION", 4)])


class ReviewRegressionTests(unittest.TestCase):
    def web(self, css, markup="", extension="html"):
        source = prooflith.Source("review.css", css)
        markup = prooflith.Source(f"review.{extension}", markup)
        nodes = prooflith.parse_elements(markup)
        report = prooflith.Report()
        prooflith.inspect_web(prooflith.source_styles(source), nodes, report)
        prooflith.inspect_markup(markup, nodes, report)
        return report

    def lines(self, items, code):
        return sorted(item["line"] for item in items if item["code"] == code)

    def test_02_background_shorthand_and_important(self):
        css = "\n".join([
            ".x{background-color:#000;background:#fff;color:#fff}",
            ".y{background-color:#fff;background:#000;color:#fff}",
            ".z{background:#000;background-color:#fff!important;background:#000;color:#fff}",
            ".a{background:#000!important;background-color:#fff;color:#fff}",
            ".b{background-image:url(hero.png);background:#fff;color:#fff}",
            ".c{background-image:url(hero.png)!important;background:#fff!important;color:#fff}",
            ".d{background-image:url(hero.png)!important;background:#fff;color:#fff}",
            ".e{background:url(hero.png) #fff!important;background-image:none!important;color:#fff}",
            ".f{background-image:url(hero.png);background:#fff no-repeat;color:#fff}",
            ".g{background:#fff;color:#fff}.g{background-image:url(hero.png)}",
        ])
        report = self.web(css)
        expected = EXPECTED["review"]["2_background"]
        self.assertEqual(self.lines(report.findings, "CONTRAST"), expected["contrast"])
        self.assertEqual(sorted(set(self.lines(report.not_checked, "CONTRAST"))), expected["not_checked"])
        self.assertTrue(all(item["measured"].startswith("1.00:1") for item in report.findings if item["code"] == "CONTRAST"))

    def test_03_remote_roots_fail_before_metadata_access(self):
        for root in (r"\\server\share\src", "//server/share/src", r"\\?\UNC\server\share\src", r"\\.\C:\src", r"\/server\share"):
            with self.subTest(root=root):
                with patch.object(Path, "lstat", side_effect=AssertionError("metadata touched")):
                    with self.assertRaisesRegex(ValueError, "UNC"):
                        prooflith.scan(root)
        if os.name == "nt":
            with patch.object(prooflith, "windows_drive_type", return_value=4) as drive_type:
                with patch.object(Path, "lstat", side_effect=AssertionError("metadata touched")):
                    with self.assertRaisesRegex(ValueError, "local Windows drive"):
                        prooflith.scan(r"Z:\project")
                drive_type.assert_called_once_with("Z:\\")

    def test_04_long_token_chain_and_font_weight_keep_cli_running(self):
        chain = ";".join(f"--t{i}:var(--t{i+1})" for i in range(1200))
        source = prooflith.Source("review.css", f":root{{{chain};--t1200:#fff}}\n"
                                  ".x{color:var(--t0);background:#fff}\n"
                                  f".y{{color:#fff;background:#fff;font-size:20px;font-weight:{'9' * 5000}}}\n"
                                  ".z{color:#fff;background:#fff;font-weight:700}\n")
        output = io.StringIO()
        with patch.object(prooflith, "load_sources", return_value=[source]), redirect_stdout(output):
            self.assertEqual(prooflith.main(["scan", str(FIXTURES), "--format", "json"]), 0)
        report = json.loads(output.getvalue())
        expected = EXPECTED["review"]["4_values"]
        self.assertEqual(self.lines(report["findings"], "CONTRAST"), expected["contrast"])
        self.assertEqual(self.lines(report["not_checked"], "CONTRAST"), expected["not_checked"])
        self.assertEqual(prooflith.resolve_value("var(--a, var(--b, #fff))", {}), "#fff")
        self.assertIsNone(prooflith.resolve_value("var(--a)", {"--a": "var(--b)", "--b": "var(--a)"}))

    def test_05_rgb_syntax_is_separated_and_finite(self):
        expected = EXPECTED["review"]["5_color"]
        red = tuple(expected["valid_red"])
        self.assertEqual(prooflith.color("rgb(1e2 0 0)"), red)
        self.assertEqual(prooflith.color("RGB(100\n0\t0)"), red)
        self.assertEqual(prooflith.color("rgb(100, 0, 0)"), red)
        self.assertEqual(prooflith.color("rgb(100 0 0 / 50%)"), (*red[:3], 0.5))
        self.assertEqual(prooflith.color("rgba(100, 0, 0, .5)"), (*red[:3], 0.5))
        for value in ("rgb(0 0 0 .5)", "rgb(0 / 0 0)", "rgb(0, 0 0, .5)", "rgb(0, 0, 0 / .5)",
                      "rgb(0,,0,0)", "rgb(0 0 0 // 1)", "rgb(0\v0 0)", "rgb(NaN 0 0)", "hsl(1e999 0% 50%)"):
            self.assertIsNone(prooflith.color(value), value)
        report = self.web(".a{color:rgb(0 0 0 .5);background:#fff}\n"
                          ".b{color:rgb(0 / 0 0);background:#fff}\n"
                          ".c{color:rgb(1e2 0 0);background:#fff}\n"
                          ".d{color:rgb(100\n0 0);background:#fff}\n"
                          ".e{color:rgb(1e999 0 0);background:#fff}")
        self.assertEqual(self.lines(report.not_checked, "CONTRAST"), expected["not_checked"])

    def test_06_transparent_focus_and_alternative_indicators(self):
        report = self.web("button{outline:none}\n"
                          "button:focus-visible{outline:2px solid rgb(0 0 0 / 0)}\n"
                          ".field input,.field select{outline:none}\n"
                          ".field input:focus,.field select:focus{border-bottom-color:var(--gold)}\n"
                          ".bgmap-city{outline:none}\n"
                          ".bgmap-city:focus-visible .bgmap-label rect{fill:var(--ink)}\n"
                          ".ok{outline:none}\n"
                          ".ok:focus-visible{outline:2px solid currentColor}\n"
                          ".cascade{outline:none}\n"
                          ".cascade:focus-visible{outline:2px solid currentColor}\n"
                          ".cascade:focus-visible{outline-color:transparent}\n")
        expected = EXPECTED["review"]["6_focus"]
        self.assertEqual(self.lines(report.findings, "FOCUS"), expected["focus"])
        self.assertEqual(self.lines(report.not_checked, "FOCUS"), expected["not_checked"])

    def test_07_motion_checks_each_family_and_effective_override(self):
        report = self.web(".x{animation:spin 3s infinite;transition:opacity 1s}\n"
                          "@media(prefers-reduced-motion:reduce){.x{animation:spin 3s infinite;transition:opacity 1s}}\n"
                          ".y{animation:spin 3s;transition-duration:1s}\n"
                          "@media(prefers-reduced-motion:reduce){.y{animation:none}}\n"
                          ".z{animation:spin 3s}\n"
                          "@media(prefers-reduced-motion:reduce){.z{animation:var(--unknown)}}\n"
                          ".priority{animation:spin 3s!important}\n"
                          "@media(prefers-reduced-motion:reduce){.priority{animation:none}}\n"
                          ".conditional{animation:spin 3s}\n"
                          "@media(prefers-reduced-motion:reduce) and (min-width:768px){.conditional{animation:none}}\n"
                          ".good{animation:spin 3s infinite;transition:transform 2s}\n"
                          "@media(prefers-reduced-motion:reduce){.good{animation-duration:0.01ms;animation-iteration-count:1;transition-duration:0s}}\n")
        expected = EXPECTED["review"]["7_motion"]
        actual = [[item["line"], item["measured"].split(":", 1)[0]] for item in report.findings if item["code"] == "MOTION"]
        self.assertEqual(actual, expected["motion"])
        self.assertEqual(self.lines(report.not_checked, "MOTION"), expected["not_checked"])

    def test_08_touch_is_measured_on_the_control(self):
        report = self.web('.nav a{height:44px}\n.nav a::after{height:1px}\n'
                          '.nav button{height:20px}\n.link, .nav a:before{width:24px}\n',
                          '<nav class="nav"><a class="link" href="/">Home</a><button>Search</button></nav>')
        self.assertEqual(self.lines(report.findings, "TOUCH"), EXPECTED["review"]["8_touch"]["touch"])
        self.assertNotIn(":before", next(item["condition"] for item in report.findings if item["line"] == 4))

    def test_09_overflow_width_conditions_and_clipped_decoration(self):
        report = self.web("@media(min-width:768px){.hero{width:700px}}\n"
                          "@media(768px <= width < 1280px){.wide{width:900px}}\n"
                          ".hero,.cta-band{position:relative;overflow:hidden}\n"
                          ".hero-glow{position:absolute;width:900px}\n"
                          '.cta-band::after{content:"";position:absolute;width:380px}\n'
                          "@media(min-width:1280px){.inactive{width:700px;white-space:nowrap}}\n"
                          "@media(min-width:30em){.unknown{width:700px}}\n"
                          "@media(max-width:480px), print {.mobile{width:480px}}\n",
                          '<section class="hero"><div aria-hidden="true"><i class="hero-glow"></i></div></section>'
                          '<section class="cta-band"><button>Go</button></section>')
        expected = EXPECTED["review"]["9_overflow"]
        self.assertEqual([[item["line"], item["measured"]] for item in report.findings if item["code"] == "OVERFLOW" and item["severity"] == "medium"], expected["overflow"])
        self.assertEqual(self.lines(report.findings, "OVERFLOW"), [2, 6, 8])
        self.assertEqual(self.lines(report.not_checked, "OVERFLOW"), expected["not_checked"])
        css_only = self.web(".hero{position:relative;overflow:hidden}\n.hero-glow{position:absolute;width:900px}")
        self.assertEqual(self.lines(css_only.findings, "OVERFLOW"), [])
        self.assertEqual(self.lines(css_only.not_checked, "OVERFLOW"), [2])

    def test_10_nested_hidden_referenced_and_dynamic_names(self):
        report = self.web("", '\n'.join([
            '<button><span><img alt="Search"></span></button>',
            '<button><span aria-hidden="true">x</span></button>',
            '<button aria-labelledby="name missing"/><span id="name" hidden><span>Find</span></span>',
            '<button aria-labelledby="empty"/><span id="empty"><i aria-hidden="true">x</i></span>',
            '<button aria-labelledby="image"/><span id="image"><img alt="Find"/></span>',
            '<label><span>Search</span><input /></label>',
            '<button aria-labelledby={target} />',
            '<button><span>{label}</span></button>',
            '<button aria-labelledby="dynamic"/><span id="dynamic"><img alt={label}/></span>',
        ]), extension="tsx")
        expected = EXPECTED["review"]["10_names"]
        self.assertEqual(self.lines(report.findings, "LABEL"), expected["label"])
        self.assertEqual(self.lines(report.not_checked, "LABEL"), expected["not_checked"])

    def test_11_android_qualifier_order_and_unsupported_combinations(self):
        def layout(folder, name, ink):
            return prooflith.Source(f"app/res/{folder}/{name}.xml",
                                    '<TextView xmlns:android="http://schemas.android.com/apk/res/android" '
                                    f'android:textColor="@color/{ink}" android:background="#fff"/>')

        def palette(folder, *colors):
            return prooflith.Source(f"app/res/{folder}/colors.xml", '<resources>' + ''.join(
                f'<color name="{name}">{value}</color>' for name, value in colors) + '</resources>')

        sources = [layout("layout-land-night", "main", "ink"), layout("layout-land-night", "orientation", "title"),
                   layout("layout-land-night", "unknown", "other"), layout("layout-sw600dp-night", "tablet", "ink"),
                   palette("values", ("ink", "#fff"), ("title", "#fff"), ("other", "#fff")),
                   palette("values-night", ("ink", "#000"), ("title", "#000")),
                   palette("values-land", ("title", "#fff")), palette("values-v31", ("other", "#000"))]
        report = prooflith.Report()
        with patch.object(prooflith, "inspect_contrast", wraps=prooflith.inspect_contrast) as contrast:
            prooflith.inspect_android(sources, report)
        expected = EXPECTED["review"]["11_android"]
        main_args = next(call.args for call in contrast.call_args_list if call.args[1].endswith("/main.xml"))
        self.assertEqual(prooflith.contrast_ratio(*main_args[3:5]), expected["night_contrast"])
        self.assertEqual([item["file"].rsplit("/", 1)[-1] for item in report.findings if item["code"] == "CONTRAST"], ["orientation.xml"])
        for file in ("unknown.xml", "tablet.xml"):
            self.assertEqual(self.lines([item for item in report.not_checked if item["file"].endswith(file)], "CONTRAST"), expected["unsupported_not_checked"])

    def test_12_skills_cover_hit_areas_and_android_runtime(self):
        for tool in ("prooflith-audit", "prooflith-states"):
            skill = (ROOT / "skills" / tool / "SKILL.md").read_text(encoding="utf-8")
            for phrase in ("44 × 44 CSS px", "48 × 48 dp", "emulator", "font scale", "Not checked", "Compose", "not supported"):
                self.assertIn(phrase, skill)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("Compose is **not supported**", readme)
        manifest = json.loads((ROOT / ".codex-plugin" / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["version"], "1.0.2")


class PathTests(unittest.TestCase):
    def test_parent_escape(self):
        with self.assertRaisesRegex(ValueError, "must not contain"):
            prooflith.scan(FIXTURES / "clean" / ".." / "defects")
        with self.assertRaises(ValueError):
            prooflith.read_source(FIXTURES / "clean", FIXTURES / "defects" / "web" / "audit.css")
        with self.assertRaisesRegex(ValueError, "escapes"):
            prooflith.read_source(FIXTURES / "clean", FIXTURES / "clean" / ".." / "defects" / "web" / "audit.css")
        with self.assertRaises(SystemExit) as failure, redirect_stderr(io.StringIO()):
            prooflith.main(["scan", str(FIXTURES / "clean" / ".." / "defects")])
        self.assertEqual(failure.exception.code, 2)

    def test_links_and_ignored_folders(self):
        self.assertTrue({"node_modules", "build", "dist", "vendor"} <= prooflith.IGNORED)
        # Windows may lack permission for actual symlinks. This also covers
        # junctions and reparse points without a privilege requirement.
        web = FIXTURES / "defects" / "web"
        def reparse(path, *args, **kwargs):
            original = lstat(path, *args, **kwargs)
            if Path(path) in (web, web / "audit.css"):
                return SimpleNamespace(st_mode=original.st_mode, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
            return original
        lstat = Path.lstat
        with patch.object(Path, "lstat", reparse):
            with self.assertRaisesRegex(ValueError, "reparse"):
                prooflith.scan(web)
            with self.assertRaisesRegex(ValueError, "reparse"):
                prooflith.read_source(web.parent, web / "audit.css")
            report = prooflith.scan(web.parent)
        self.assertFalse(any(item["file"].startswith("web/") for item in report["findings"]))
        self.assertTrue(any(item.get("file") == "web" for item in report["not_checked"]))
        with patch.object(prooflith, "IGNORED", prooflith.IGNORED | {"web"}):
            report = prooflith.scan(FIXTURES / "defects")
        self.assertFalse(any(item["file"].startswith("web/") for item in report["findings"]))

    def test_actual_symbolic_links(self):
        with tempfile.TemporaryDirectory(dir=ROOT / "tests") as directory:
            root = Path(directory)
            target = FIXTURES / "defects" / "web"
            dir_link = root / "outside-dir"
            file_link = root / "outside.css"
            try:
                os.symlink(target, dir_link, target_is_directory=True)
                os.symlink(target / "audit.css", file_link)
            except (OSError, NotImplementedError) as error:
                self.skipTest(f"Symbolic links unavailable ({error})")
            report = prooflith.scan(root)
            self.assertEqual(report["files_scanned"], 0)
            self.assertEqual({item.get("file") for item in report["not_checked"] if "file" in item},
                             {"outside-dir", "outside.css"})
            with self.assertRaisesRegex(ValueError, "reparse"):
                prooflith.scan(dir_link)

    def test_android_external_entity_is_rejected(self):
        report = prooflith.Report()
        source = prooflith.Source("res/layout/example.xml", '<!DOCTYPE x SYSTEM "file:///outside.xml"><x/>')
        self.assertEqual(prooflith.parse_android(source, report), [])
        self.assertIn("DOCTYPE", report.not_checked[0]["reason"])


class SecondReviewTests(unittest.TestCase):
    def scan_web(self, css, markup="", extension="html", script=""):
        sources = [prooflith.Source("review.css", css), prooflith.Source(f"review.{extension}", markup)]
        if script:
            sources.append(prooflith.Source("review.js", script))
        with patch.object(prooflith, "load_sources", return_value=sources):
            return prooflith.scan(FIXTURES)

    def at(self, report, section, code, line):
        return [item for item in report[section] if item["code"] == code and item.get("line") == line]

    def test_priority_tokens_and_adjacent_rules(self):
        report = self.scan_web("\n".join([
            r""".x[data-k='a{b};/*q*/']{content:"}/**/;{";/* outside */color:#fff;background:#fff}""",
            ".y{color:#fff ! /* c */ IMPORTANT;color:#000;background:#fff}",
            ".z{color:#fff}",
            ".z{background:#fff}",
            r".escaped{color:#fff !\69mportant;color:#000;background:#fff}",
            ".overridden{color:#fff;background:#fff}",
            ".overridden{color:#000}",
        ]))
        contrasts = [item for item in report["findings"] if item["code"] == "CONTRAST"]
        self.assertEqual([item["line"] for item in contrasts], [1, 2, 3, 5])
        self.assertTrue(all(item["measured"].startswith("1.00:1") for item in contrasts))
        self.assertFalse(any(item["code"] == "CONTRAST" for item in report["not_checked"]))

    def test_conditional_layers_nesting_and_font_shorthand(self):
        cases = {
            "layer": "@layer base,theme;@layer base{.x{color:#fff;background:#fff}}@layer theme{.x{color:#000;background:#fff}}",
            "supports": "@supports (display:definitely-invalid){.x{color:#fff;background:#fff}}",
            "nesting": ".x{color:#fff;background:#fff;& {color:#fff;background:#fff} color:#000}",
            "container": "@container card (width > 20px){.x{color:#fff;background:#fff}}",
            "font": ".x{font:700 20px/1.2 sans-serif;color:#777;background:#fff}",
        }
        for case, css in cases.items():
            with self.subTest(case=case):
                report = self.scan_web(css)
                self.assertFalse(self.at(report, "findings", "CONTRAST", 1))
                self.assertTrue(self.at(report, "not_checked", "CONTRAST", 1))
        report = prooflith.scan(FIXTURES / "defects")
        self.assertTrue(any(item.get("file") == "web/scale.scss" for item in self.at(report, "not_checked", "FONT", 3)))

    def test_unresolved_paint_stays_at_the_declaration(self):
        report = self.scan_web("\n".join([
            ".a{color:color-mix(in srgb,#fff 75%,#000);background:#fff}",
            ".b{color:oklch(100% 0 0);background:#fff}",
            ".c{color:#222;background:currentColor}",
            ".d{background:#fff;background:red blue;color:#fff}",
            ".e{color:#fff}",
        ]))
        for line in range(1, 6):
            self.assertTrue(self.at(report, "not_checked", "CONTRAST", line))
            self.assertFalse(self.at(report, "findings", "CONTRAST", line))

    def test_calc_and_logical_padding(self):
        report = self.scan_web("\n".join([
            "button.a{width:calc(20px + 10px);height:44px;box-sizing:border-box}",
            "button.b{box-sizing:content-box;width:24px;padding-inline:12px;border-width:0;border-style:none}",
            "button.c{height:20px;padding-block:10px 12px}",
            "button.d{width:calc(80% - 10px)}",
            "button.e{width:24px;padding-inline:var(--pad)}",
            ".f{width:calc(400px - 10px)}",
            "button.g{width:20px;box-sizing:border-box;padding-inline:24px}",
        ]), '<button class="a">A</button><button class="b">B</button><button class="c">C</button>'
            '<button class="d">D</button><button class="e">E</button><div class="f"></div><button class="g">G</button>')
        self.assertIn("30px", self.at(report, "findings", "TOUCH", 1)[0]["measured"])
        self.assertIn("42px", self.at(report, "findings", "TOUCH", 3)[0]["measured"])
        self.assertFalse(self.at(report, "findings", "TOUCH", 2))
        self.assertFalse(self.at(report, "not_checked", "TOUCH", 2))
        for line in (4, 5):
            self.assertFalse(self.at(report, "findings", "TOUCH", line))
            self.assertTrue(self.at(report, "not_checked", "TOUCH", line))
        self.assertIn("390px", self.at(report, "findings", "OVERFLOW", 6)[0]["measured"])
        self.assertFalse(self.at(report, "findings", "TOUCH", 7))
        self.assertFalse(self.at(report, "not_checked", "TOUCH", 7))

    def test_light_dark_requires_effective_color_scheme(self):
        for value in ("light-dark(#000,#fff)", "var(--ink)"):
            with self.subTest(value=value):
                report = self.scan_web(f":root{{color-scheme:light dark;--ink:light-dark(#000,#fff)}}\n"
                                       f".x{{color:{value};background:light-dark(#fff,#000);border-color:#444}}")
                self.assertFalse(any(item["code"] in {"DARK", "CONTRAST"} for item in report["findings"]))
                self.assertTrue(self.at(report, "not_checked", "CONTRAST", 2))
                self.assertTrue(any("color-scheme" in item["reason"] for item in self.at(report, "not_checked", "DARK", 2)))

    def test_android_res_roots(self):
        project = FIXTURES / "android-roots"
        main = project / "app" / "src" / "main"
        for root, relative in ((main / "res", "layout/main.xml"), (main, "res/layout/main.xml"),
                               (project, "app/src/main/res/layout/main.xml")):
            with self.subTest(root=root):
                report = prooflith.scan(root)
                self.assertEqual(report["files_scanned"], 2)
                contrast = self.at(report, "findings", "CONTRAST", 1)[0]
                self.assertEqual(contrast["file"], relative)
                self.assertIn("1.00:1", contrast["measured"])
        standalone = prooflith.scan(FIXTURES / "defects" / "android" / "res")
        self.assertEqual((standalone["files_scanned"], len(standalone["findings"])), (2, 6))

    def test_template_classes_preserve_static_tokens_but_defer_overflow(self):
        for extension, substitution in (("html", "hero-v{{ variant }}"), ("blade.php", "{{ $variant }}"),
                                        ("twig", '{% if variant == "wide" %}hero-wide{% endif %}'),
                                        ("html.erb", '<%= "hero-wide" if wide %>')):
            with self.subTest(extension=extension):
                markup = f'<section class="hero {substitution}"><i class="glow" aria-hidden="true"></i></section>'
                source = prooflith.Source(f"review.{extension}", markup)
                nodes = prooflith.parse_elements(source)
                self.assertIn("hero", prooflith.classes(nodes[0]))
                self.assertNotIn("hero-v", prooflith.classes(nodes[0]))
                report = self.scan_web(".hero{position:relative;overflow:hidden}\n"
                                       ".glow{position:absolute;width:900px}\n.other .glow{width:1100px}", markup, extension)
                for line in (2, 3):
                    self.assertFalse(self.at(report, "findings", "OVERFLOW", line))
                    self.assertTrue(self.at(report, "not_checked", "OVERFLOW", line))

    def test_dynamic_candidates_and_box_shadow_focus(self):
        report = self.scan_web(".chip:focus-visible{outline:none;box-shadow:0 0 0 2px #fff,0 0 0 4px #000}\n"
                               "button:focus{outline:2px solid transparent}\n#view{outline:none}",
                               '<button class="chip">Swatch</button>\n<button id="search"></button>\n'
                               '<main id="view" tabindex="-1">Content</main>',
                               script="search.setAttribute('aria-label', text); view.classList.add('ready'); view.focus();")
        self.assertFalse(self.at(report, "findings", "FOCUS", 1))
        self.assertTrue(self.at(report, "not_checked", "FOCUS", 1))
        for code, line in (("FOCUS", 2), ("FOCUS", 3), ("LABEL", 2)):
            item = self.at(report, "findings", code, line)[0]
            self.assertEqual((item["severity"], item["candidate"]), ("low", "dynamic"))
            self.assertTrue(self.at(report, "not_checked", code, line))
        self.assertIn("candidate: dynamic", prooflith.markdown(report))
        static = self.scan_web("button{all:unset;display:block}\nbutton:focus-visible{outline:2px solid transparent}")
        self.assertEqual(self.at(static, "findings", "FOCUS", 2)[0]["severity"], "high")

    def test_hidden_opt_in_and_scan_limits(self):
        root = FIXTURES / "source-scope"
        default = prooflith.scan(root)
        self.assertEqual(default["files_scanned"], 1)
        self.assertEqual({item.get("file") for item in default["not_checked"] if "Hidden" in item["reason"]},
                         {".hidden.css", ".nested"})
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(prooflith.main(["scan", str(root), "--include-hidden", "--format", "json"]), 0)
        self.assertEqual(json.loads(output.getvalue())["files_scanned"], 3)
        with patch.object(prooflith, "MAX_SOURCE_BYTES", 8), patch.object(prooflith, "MAX_SOURCE_FILES", 1):
            limited = prooflith.scan(root, include_hidden=True)
        self.assertEqual(limited["files_scanned"], 0)
        self.assertTrue(any("byte limit" in item["reason"] and item.get("file") == ".hidden.css" for item in limited["not_checked"]))
        self.assertTrue(any("File limit" in item["reason"] and item.get("file") == "visible.html" for item in limited["not_checked"]))

    def test_cross_rule_cascade_and_hidden_ancestors(self):
        report = self.scan_web(".x{color:#fff;background:#fff}\n"
                               ".other{padding:10px}\n"
                               ".x{color:#000}\n"
                               ".hidden{visibility:hidden}\n"
                               ".wide{width:840px}\n"
                               ".y{color:#fff;background:#fff}\n"
                               "@supports(display:grid){.override{color:#000}}\n"
                               ".inline{color:#fff;background:#fff}",
                               '<p class="x">X</p><div class="hidden"><p class="wide">Wide</p></div>'
                               '<p class="y override">Y</p><p class="inline" style="color:#000">Inline</p>')
        for code, line in (("CONTRAST", 1), ("CONTRAST", 3), ("OVERFLOW", 5), ("CONTRAST", 6), ("CONTRAST", 7), ("CONTRAST", 8)):
            self.assertFalse(self.at(report, "findings", code, line))
            self.assertTrue(self.at(report, "not_checked", code, line))


class ThirdReviewTests(unittest.TestCase):
    def scan_web(self, css, markup="", script=""):
        sources = [prooflith.Source("review.css", css), prooflith.Source("review.html", markup)]
        if script:
            sources.append(prooflith.Source("review.js", script))
        output = io.StringIO()
        with patch.object(prooflith, "load_sources", return_value=sources), redirect_stdout(output):
            self.assertEqual(prooflith.main(["scan", str(FIXTURES), "--format", "json"]), 0)
        return json.loads(output.getvalue())

    def assert_deferred(self, report, code, reason, *, lines=()):
        self.assertFalse([item for item in report["findings"] if item["code"] == code])
        matches = [item for item in report["not_checked"] if item["code"] == code and reason in item["reason"]]
        self.assertTrue(matches, report["not_checked"])
        self.assertTrue(set(lines) <= {item.get("line") for item in matches}, matches)
        return matches

    def test_review_9_has_relative_child(self):
        report = self.scan_web(".card{color:#fff;background:#fff}.card:has(> img){color:#000}",
                               '<div class="card"><img alt="Photo"></div>')
        self.assert_deferred(report, "CONTRAST", "functional selector", lines=(1,))

    def test_review_18_registered_initial_value(self):
        report = self.scan_web('@property --ink{syntax:"<color>";inherits:false;initial-value:#000}\n'
                               '.card{color:var(--ink,#fff);background:#fff}')
        self.assert_deferred(report, "CONTRAST", "@property registration", lines=(2,))

    def test_review_20_white_space_with_longhands(self):
        report = self.scan_web('.card{white-space:nowrap;white-space-collapse:collapse;text-wrap-mode:wrap;width:280px}')
        self.assert_deferred(report, "OVERFLOW", "longhands affect wrapping", lines=(1,))

    def test_keyrush_palette(self):
        report = self.scan_web(':root{--ink:#111}\n:root[data-palette="dark"]{--ink:#eee}\n'
                               ':root[data-palette="midnight"]{--ink:#fff}\n.key{color:#111}',
                               script="document.documentElement.dataset.palette = theme === 'midnight' ? 'midnight' : 'dark';")
        evidence = self.assert_deferred(report, "DARK", "data-theme or data-palette selector", lines=(2,))
        self.assertEqual(evidence[0]["file"], "review.css")

    def test_nested_is_with_quoted_attribute_and_selector_list(self):
        selector = '.card:is(section > :where(.card, [data-key="), >"]), .featured)'
        self.assertEqual(prooflith.split_selectors(selector + ', #other'), [selector, '#other'])
        self.assertEqual(prooflith.selector_tail('main > ' + selector), selector)
        report = self.scan_web('.card{color:#fff;background:#fff}\n' + selector + ', #other{color:#000}')
        self.assert_deferred(report, "CONTRAST", "functional selector", lines=(1, 2))

    def test_where_can_change_inherited_token_through_alias(self):
        report = self.scan_web(':root{--ink:#fff;--label:var(--ink)}\n'
                               '.card{color:var(--label);background:#fff}\n'
                               '.card:where(section > .card, .featured + .card){--ink:#000}')
        self.assert_deferred(report, "CONTRAST", "functional selector can change a referenced token", lines=(2,))

    def test_complex_not_in_ancestor(self):
        report = self.scan_web('.card{color:#fff;background:#fff}\n'
                               'section:not(main > section) > .card{color:#000}',
                               '<section><p class="card">Text</p></section>')
        self.assert_deferred(report, "CONTRAST", "functional selector", lines=(1, 2))

    def test_nth_child_of_complex_list(self):
        selector = 'li:nth-child(2n + 1 of ul > li, .featured + li)'
        self.assertEqual(prooflith.selector_tail(selector), selector)
        report = self.scan_web('li{color:#fff;background:#fff}\n' + selector + '{color:#000}')
        self.assert_deferred(report, "CONTRAST", "functional selector", lines=(1, 2))

    def test_disjoint_id_and_quoted_function_text_keep_contrast(self):
        report = self.scan_web('#card[data-note=":has(> img)"]{color:#fff;background:#fff}\n'
                               '#other:has(> img){color:#000}')
        self.assertEqual([item['line'] for item in report['findings'] if item['code'] == 'CONTRAST'], [1])

    def test_registered_variable_through_nested_background_fallback_and_alias(self):
        report = self.scan_web('@property --paper{syntax:"<color>";inherits:false;initial-value:#000}\n'
                               ':root{--bg:var(--missing,var(--paper,#fff))}\n'
                               '.card{color:#fff;background:var(--bg)}')
        self.assert_deferred(report, "CONTRAST", "@property registration", lines=(3,))

    def test_registered_names_are_case_sensitive_and_scoped_by_reference(self):
        report = self.scan_web(r'@property --\69 nk{syntax:"<color>";inherits:false;initial-value:#000}' '\n'
                               ':root{--ink:22px}\n'
                               '#registered{color:var(--ink,#fff);background:#fff}\n'
                               '#regular{color:var(--Ink,#fff);background:#fff}')
        self.assertTrue(any(item['code'] == 'CONTRAST' and item.get('line') == 3 and '@property' in item['reason']
                            for item in report['not_checked']))
        self.assertEqual([item['line'] for item in report['findings'] if item['code'] == 'CONTRAST'], [4])

    def test_each_white_space_longhand_defers_overflow(self):
        for longhand in ('white-space-collapse:preserve', 'text-wrap-mode:nowrap', 'white-space-trim:discard-before'):
            with self.subTest(longhand=longhand):
                css = '.card{width:600px;\n' + longhand + '}\n'
                self.assert_deferred(self.scan_web(css), "OVERFLOW", "longhands affect wrapping", lines=(1, 2))
        control = self.scan_web('.card{white-space:nowrap;width:280px}')
        self.assertTrue(any(item['code'] == 'OVERFLOW' and 'nowrap' in item['measured'] for item in control['findings']))

    def test_theme_selectors_and_root_markup_classes(self):
        for css, markup in (('[data-theme]{--ink:#eee}', ''), ('html:is(.night, .midnight){--ink:#eee}', ''),
                            ('body.theme-dark .card{--ink:#eee}', ''), ('', '<body class="night-mode"></body>'),
                            ('', '<main data-theme="dark"></main>')):
            with self.subTest(css=css, markup=markup):
                self.assert_deferred(self.scan_web(css + '\n.card{color:#000}', markup), "DARK", "Verify the active palette")

    def test_script_palette_signals_and_static_control(self):
        for script in ("document.documentElement.dataset['theme'] = current;",
                       "document.body.classList.toggle('theme-dark', dark);",
                       "document.body.classList.replace('light', 'nightMode');",
                       "document.body.classList.add(midnightClass);",
                       "document.body.setAttribute('data-palette', 'midnight');"):
            with self.subTest(script=script):
                self.assert_deferred(self.scan_web('.card{color:#000}', script=script), "DARK", "theme selection in script")
        evidence = self.assert_deferred(self.scan_web('.card{color:#000}',
                                        "<script>\n document.body.classList.add('night');\n</script>"),
                                        "DARK", "theme selection in script", lines=(2,))
        self.assertEqual(evidence[0]['file'], 'review.html')
        control = self.scan_web('.card{color:#000}', script="// document.body.dataset.theme = 'night';")
        self.assertEqual([item['code'] for item in control['findings']], ['DARK'])


class SecurityHardeningTests(unittest.TestCase):
    def scan_inputs(self, files, *, cli=False):
        with tempfile.TemporaryDirectory(dir=ROOT / "tests") as directory:
            for name, content in files.items():
                (Path(directory) / name).write_text(content, encoding="utf-8", newline="")
            if not cli:
                return prooflith.scan(directory)
            output, errors = io.StringIO(), io.StringIO()
            with redirect_stdout(output), redirect_stderr(errors):
                result = prooflith.main(["scan", directory, "--format", "json"])
            self.assertEqual(result, 0)
            self.assertEqual(errors.getvalue(), "")
            return json.loads(output.getvalue())

    def assert_file_deferred(self, report, file, reason, *, line=None):
        entries = [item for item in report["not_checked"]
                   if item.get("file") == file and reason in item["reason"]]
        self.assertTrue(entries, report)
        if line is not None:
            self.assertEqual({item.get("line") for item in entries}, {line})
        self.assertFalse(any(item["file"] == file for item in report["findings"]))

    def test_unterminated_regions_and_tag_finish_within_three_seconds(self):
        cases = (
            ("bad.html", "<a {" * 16000, "Malformed tag"),
            ("bad.html", "<!-- " * 16000 + "<img>", "Unterminated HTML comment"),
            ("bad.html", "<style>" * 16000, "Unterminated <style> region"),
            ("bad.css", "/* " * 16000 + "a{font-size:10px}", "Unterminated block comment"),
            ("bad.scss", "/* " * 16000 + "a{font-size:10px}", "Unterminated block comment"),
            ("bad.js", "/* " * 16000 + "document.body.dataset.theme = 'night';", "Unterminated block comment"),
            ("bad.jsx", "{/* " * 16000 + "<img>", "Unterminated JSX comment"),
            ("bad.html", "<script>/* document.body.dataset.theme = 'night';</script>", "Unterminated block comment"),
            ("bad.html", "<style>/* a{font-size:10px}</style>", "Unterminated block comment"),
        )
        for file, text, reason in cases:
            with self.subTest(file=file, reason=reason):
                start = monotonic()
                report = self.scan_inputs({file: text})
                self.assertLess(monotonic() - start, 3)
                self.assert_file_deferred(report, file, reason, line=1)

    def test_comments_preserve_offsets_and_do_not_hide_closed_regions(self):
        report = self.scan_inputs({
            "page.html": '<!-- <img> -->\n<style>/* a{font-size:2px} */\n'
                         'a[data-note="/*"] {font-size:10px}\n</style>\n<img>\n<!-- <img>',
        })
        self.assertEqual({(item["code"], item["line"]) for item in report["findings"]},
                         {("FONT", 3), ("ALT", 5)})
        self.assertTrue(any(item.get("line") == 6 and "Unterminated HTML comment" in item["reason"]
                            for item in report["not_checked"]))

    def test_file_budgets_are_reported(self):
        with patch.object(prooflith, "MAX_PARSE_STEPS", 32):
            report = self.scan_inputs({"many.html": "<img>" + "<p></p>" * 100, "ok.html": "<img>"})
        self.assert_file_deferred(report, "many.html", "Per-file processing budget")
        self.assertEqual([(item["file"], item["code"]) for item in report["findings"]], [("ok.html", "ALT")])
        with patch.object(prooflith, "MAX_PARSE_SECONDS", 0):
            report = self.scan_inputs({"slow.css": "a{font-size:10px}"})
        self.assert_file_deferred(report, "slow.css", "Per-file processing budget")

    def test_nested_selector_limits(self):
        cases = (
            ("a,b{" * 40 + "font-size:10px;" + "}" * 40, "selector length"),
            ("a,b{" + "&,&{" * 9 + "font-size:10px;" + "}" * 10, "selector count"),
            ("&&&&{" * 20 + "font-size:10px;" + "}" * 20, "selector length"),
            ("@media all{" * 33 + "a{font-size:10px}" + "}" * 33, "nesting depth"),
        )
        for css, reason in cases:
            with self.subTest(reason=reason):
                start = monotonic()
                report = self.scan_inputs({"nested.scss": css})
                self.assertLess(monotonic() - start, 3)
                self.assert_file_deferred(report, "nested.scss", reason)

    def test_long_css_sections_are_deferred_with_locations(self):
        long_value = " ".join(["1rem"] * 4000)
        long_query = ", ".join(["(min-width: 20px)"] * 800)
        cases = (
            ("oversized.css", "\n.card { --scale: " + long_value + "; width: 900px }", "declaration length"),
            ("oversized.css", '\n.card { --label: "' + "\u00e9" * 4200 + '" }', "declaration length"),
            ("oversized.css", "\n@media " + long_query + " { .card { width: 900px } }", "at-rule prelude length"),
            ("oversized.css", '\n@import "' + "a" * 8000 + '";', "at-rule prelude length"),
            ("oversized.jsx", '\n<div style={{width: "' + long_value + '"}} />', "inline style length"),
        )
        for file, content, reason in cases:
            with self.subTest(file=file, reason=reason):
                start = monotonic()
                report = self.scan_inputs({file: content, "valid.html": "<img>"})
                self.assertLess(monotonic() - start, 5)
                self.assert_file_deferred(report, file, reason, line=2)
                self.assertEqual([(item["file"], item["code"]) for item in report["findings"]], [("valid.html", "ALT")])

    def test_css_whitespace_is_accepted_within_limits(self):
        padding = " " * 3000
        css = (f'\n@media screen{padding}and (min-width: 768px) or print {{ .card {{\n'
               f'  WIDTH : calc(1599px{padding}+ 1px);\n'
               '} }\n'
               f'.note {{ font-size: var(--regular,{padding}10px) !\\69mportant; '
               'font-size: 16px !important\\ ; }')
        start = monotonic()
        report = self.scan_inputs({"style.css": css, "page.html": '<div class="card"></div>'})
        self.assertLess(monotonic() - start, 5)
        overflow = [item["measured"] for item in report["findings"] if item["code"] == "OVERFLOW"]
        self.assertEqual(overflow, ["Fixed width 1600px; viewport 768px"])
        self.assertEqual([item["line"] for item in report["findings"] if item["code"] == "FONT"], [5])

    def test_indexed_cross_file_checks_finish_within_five_seconds(self):
        count = 1600
        css = "".join(f'#panel-{i} > button.action-{i}:focus {{ outline: none }}\n'
                      f'#panel-{i} > button.action-{i} {{ width: 1500px }}\n' for i in range(count))
        page = "".join(f'<section id="panel-{i}"><button class="action-{i}">Open</button></section>\n'
                       for i in range(count))
        start = monotonic()
        report = self.scan_inputs({"style.css": css, "page.html": page})
        self.assertLess(monotonic() - start, 5)
        self.assertEqual(sum(item["code"] == "FOCUS" for item in report["findings"]), count)
        self.assertEqual(sum(item["code"] == "OVERFLOW" for item in report["findings"]), count)
        self.assertFalse(any("budget exceeded" in item["reason"] for item in report["not_checked"]))

    def test_budget_exhaustion_inside_shared_analysis_is_not_checked(self):
        matches = prooflith.ElementIndex.matches_parts
        for limit in ("time", "steps"):
            with self.subTest(limit=limit):
                entered = False

                def exhaust(index, parts, node):
                    nonlocal entered
                    entered = True
                    if limit == "time":
                        index.budget.deadline = 0
                    else:
                        index.budget.remaining = 0
                    return matches(index, parts, node)

                start = monotonic()
                with patch.object(prooflith.ElementIndex, "matches_parts", exhaust):
                    report = self.scan_inputs({"style.css": '.card { width: 900px }',
                                               "page.html": '<img><div class="card"></div>'}, cli=True)
                self.assertLess(monotonic() - start, 5)
                self.assertTrue(entered)
                self.assertTrue(any(item["code"] == "SCAN-BUDGET" for item in report["not_checked"]))
                self.assertEqual({item["file"] for item in report["not_checked"] if "Shared checks for this file" in item["reason"]},
                                 {"style.css", "page.html"})
                self.assertEqual([item["code"] for item in report["findings"]], ["ALT"])
                markdown = prooflith.markdown(report)
                self.assertIn("Scan incomplete.", markdown)
                self.assertNotIn("PASS", markdown)

    def test_budget_applies_before_file_analysis(self):
        for limit in ("MAX_SCAN_STEPS", "MAX_SCAN_SECONDS"):
            with self.subTest(limit=limit), patch.object(prooflith, limit, 0):
                report = self.scan_inputs({"page.html": "<img>"})
                self.assertEqual(report["files_scanned"], 0)
                self.assertEqual(report["findings"], [])
                self.assertTrue(any("Whole-scan processing budget exceeded" in item["reason"]
                                    for item in report["not_checked"]))

    def test_malformed_attribute_and_unexpected_error_are_isolated(self):
        parse = prooflith.parse_elements

        def sometimes_fails(source, text):
            if source.file == "unexpected.html":
                raise TypeError("private parser state")
            return parse(source, text)

        with patch.object(prooflith, "parse_elements", side_effect=sometimes_fails):
            report = self.scan_inputs({"broken.html": "<p>ok</p>\n<a } x=>{ >",
                                       "unexpected.html": "<img>", "valid.html": "<img>"}, cli=True)
        self.assert_file_deferred(report, "broken.html", "Malformed attribute value", line=2)
        self.assert_file_deferred(report, "unexpected.html", "unexpected error")
        self.assertNotIn("private parser state", json.dumps(report))
        self.assertEqual([(item["file"], item["code"]) for item in report["findings"]], [("valid.html", "ALT")])

    def test_markdown_escapes_control_characters_in_findings_and_paths(self):
        controls = [*range(0x20), *range(0x7f, 0xa0), *range(0x202a, 0x202f), *range(0x2066, 0x206a)]
        raw = "".join(map(chr, controls))
        file = "style\x85\u202e`.css"
        report = self.scan_inputs({file: f'a[data-note="{raw}"] {{font-size:10px}}',
                                   "credentials\u2069.css": ""})
        self.assertTrue(any(raw in item["condition"] for item in report["findings"]))
        rendered = prooflith.markdown(report)
        for point in controls:
            with self.subTest(point=point):
                expected = f"\\x{point:02x}" if point < 0x100 else f"\\u{point:04x}"
                self.assertIn(expected, rendered)
                if point != 10:  # Markdown itself uses line feeds.
                    self.assertNotIn(chr(point), rendered)
        self.assertIn("style\\x85\\u202e`.css", rendered)
        self.assertIn("credentials\\u2069.css", rendered)

    def test_hard_link_is_skipped_before_opening(self):
        with tempfile.TemporaryDirectory(dir=ROOT / "tests") as directory:
            parent = Path(directory)
            root = parent / "scan"
            root.mkdir()
            outside = parent / "outside.css"
            outside.write_text("a{font-size:10px}", encoding="utf-8")
            os.link(outside, root / "linked.css")
            with patch.object(Path, "open") as opened:
                report = prooflith.scan(root)
            opened.assert_not_called()
        self.assertEqual(report["files_scanned"], 0)
        self.assert_file_deferred(report, "linked.css", "multiple hard links")

    def test_additional_credential_formats_are_redacted(self):
        suffix = "SYNTHETIC_0123456789"
        samples = {
            **{name + suffix: "[REDACTED]" for name in
               ("sk_live_", "rk_live_", "sk_test_", "glpat-", "npm_", "ya29.", "ghs_", "ghr_", "ghu_")},
            f"https://hooks.slack.com/services/TEST/TEST/{suffix}": "[REDACTED]",
            f"SG.{suffix}.{suffix}": "[REDACTED]",
            "AccountKey=dGVzdA==;EndpointSuffix=example": "AccountKey=[REDACTED];EndpointSuffix=example",
        }
        for sample, expected in samples.items():
            with self.subTest(sample=sample):
                self.assertEqual(prooflith.redact(sample), expected)

    def test_report_excerpts_are_redacted_before_truncation(self):
        token = "ghu_" + "Z" * 100
        css = '.card[data-note="' + "a" * 145 + token + " " + "b" * 200 + '"]'
        css += '{font-size:10px;color:#777;background-image:url(bg.png)}'
        report = self.scan_inputs({"style.css": css}, cli=True)
        condition = next(item["condition"] for item in report["findings"] if item["code"] == "FONT")
        reason = next(item["reason"] for item in report["not_checked"] if item["code"] == "CONTRAST")
        self.assertEqual(len(condition), 200)
        self.assertEqual(len(reason), 200)
        self.assertIn("[REDACTED]", condition)
        self.assertNotIn("ghu_", json.dumps(report))
        self.assertNotIn("ghu_", prooflith.markdown(report))

    def test_oversized_report_field_is_redacted_under_five_seconds(self):
        value = "synthetic note " * 30000 + "ghu_SYNTHETIC_012345"
        start = monotonic()
        report = prooflith.redact_report({"condition": value})
        self.assertLess(monotonic() - start, 5)
        self.assertEqual(report["condition"], "[REDACTED]")


if __name__ == "__main__":
    unittest.main()
