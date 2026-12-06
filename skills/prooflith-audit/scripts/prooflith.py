#!/usr/bin/env python3
"""Versioned, offline source checks for existing interfaces."""

import argparse
from bisect import bisect_right
from collections import ChainMap, defaultdict
from colorsys import hls_to_rgb
from dataclasses import dataclass, field, replace
from html import unescape
import json
from math import isfinite
import os
from pathlib import Path
import re
import stat
import sys
from xml.parsers import expat


RULES_VERSION = "1.0.4"
SEVERITY = {"low": 1, "medium": 2, "high": 3}
IGNORED = {"node_modules", "build", "dist", "vendor"}
SECRET_PREFIXES = (".env", "id_rsa", "id_ed25519", "credentials", "secrets")
SECRET_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx")
SECRET_NAMES = {"keystore.properties", "local.properties", "google-services.json"}
MAX_SOURCE_BYTES = 2 * 1024 * 1024
MAX_SOURCE_FILES = 20_000
WEB = {".css", ".scss", ".html", ".htm", ".jsx", ".tsx", ".vue", ".svelte",
       ".jinja", ".jinja2", ".j2", ".twig", ".erb", ".blade"}
SCRIPTS = {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"}
CSS = {".css", ".scss"}
STYLE_REGION = re.compile(r"<style\b[^>]*>(.*?)</style\s*>", re.I | re.S)
COMMENT = re.compile(r"/\*[\s\S]*?\*/")
QUOTED = r'''"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\x60(?:\\.|[^\x60\\])*\x60'''
SECRET_TOKEN = re.compile(
    r"-----BEGIN (?:[A-Z0-9-]+ )*PRIVATE KEY-----"
    r"(?:(?:(?!-----)[\s\S])*-----END (?:[A-Z0-9-]+ )*PRIVATE KEY-----"
    r"|(?:[ \t]*\r?\n[A-Za-z0-9+/=]{16,})+)?"
    r"|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,}|(?:ghp_|gho_|github_pat_)[A-Za-z0-9_]+"
    r"|xox[baprs]-[A-Za-z0-9-]+|AIza[0-9A-Za-z_-]{35}"
    r"|eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*"
)
SECRET_VALUE = re.compile(
    r'''(?P<label>(?<![A-Za-z0-9])(?:api[_-]?key|key|token|secret|password|passwd|authorization)["'`]?
        (?:[ \t]*[:=]\s*|[ \t]+)(?:(?:bearer|basic|token)[ \t]+)?)'''
    rf'''(?P<value>{QUOTED}|[^\s"'`,;<>{{}}\[\]()]+)''',
    re.I | re.S | re.X,
)
CSS_PART = re.compile(QUOTED + r"|\\[^\n]|[(){}\[\];,]", re.S)
TAG = re.compile(r"</?([A-Za-z][\w:.-]*)(?=[\s/>])")
WORD = r"[+-]?(?:[0-9]*\.[0-9]+|[0-9]+)(?:e[+-]?[0-9]+)?"
DIMENSION = re.compile(rf"({WORD})([a-z%]+)?", re.I)
COLORS = {
    "black": "#000", "white": "#fff", "red": "#f00", "green": "#008000",
    "blue": "#00f", "yellow": "#ff0", "gray": "#808080", "grey": "#808080",
    "silver": "#c0c0c0", "maroon": "#800000", "purple": "#800080",
    "fuchsia": "#f0f", "lime": "#0f0", "olive": "#808000", "navy": "#000080",
    "teal": "#008080", "aqua": "#0ff", "orange": "#ffa500",
    "rebeccapurple": "#639", "transparent": "#0000",
}
SPACE_PROPERTY = re.compile(r"(?:margin|padding|gap|(?:row|column)-gap|inset)(?:-[a-z]+)*$")
IMAGE = re.compile(r"(?:url|(?:repeating-)?(?:linear|radial|conic)-gradient|(?:-webkit-)?image-set|image|cross-fade)\s*\(", re.I)
TOKEN_REF = re.compile(r"(?i:var)\(\s*(--[\w-]+)\s*(?:,\s*(.*))?\)|(\$[\w-]+)", re.S)
NUMBERS = re.compile(rf"({WORD})(%)?", re.I)
CSS_WHITESPACE = " \t\n\r\f"
CSS_ESCAPE = r"\\(?:[0-9a-f]{1,6}(?:\r\n|[ \t\n\r\f])?|[^\n\r\f])"
SELECTOR_TOKEN = re.compile(QUOTED + rf"|{CSS_ESCAPE}|[()[\],>+~]|\|\||[ \t\n\r\f]+", re.I | re.S)
SELECTOR_COMBINATOR = re.compile(r"[ \t\n\r\f]+|[>+~]|\|\|")
SELECTOR_COMMA = re.compile(",")
FUNCTIONAL_SELECTOR = re.compile(r":(?:has|is|where|not|nth-(?:last-)?child)\(", re.I)
CUSTOM_NAME = rf"(?:[\w-]|{CSS_ESCAPE})+"
PROPERTY_REGISTRATION = re.compile(rf"(?i:@property)\s+({CUSTOM_NAME})", re.I)
TOKEN_USE = re.compile(QUOTED + rf"|(?<![\w-])(?:(?i:var)\(\s*({CUSTOM_NAME})|(\$[\w-]+))", re.I | re.S)
PRIORITY_TOKEN = re.compile(QUOTED + rf"|{CSS_ESCAPE}|![ \t\n\r\f]*((?:[\w-]|{CSS_ESCAPE})+)[ \t\n\r\f]*\Z",
                            re.I | re.S | re.ASCII)


def secret_filename(name):
    name = name.casefold()
    return name in SECRET_NAMES or name.startswith(SECRET_PREFIXES) or name.endswith(SECRET_SUFFIXES)


def redact(text):
    def replace_value(match):
        value = match["value"]
        quoted = value[0] in "\"'`"
        content = value[1:-1] if quoted else value
        if len(content) < 16:
            return match[0]
        marker = f"{value[0]}[REDACTED]{value[-1]}" if quoted else "[REDACTED]"
        return match["label"] + marker

    return SECRET_TOKEN.sub("[REDACTED]", SECRET_VALUE.sub(replace_value, text))


def redact_report(value):
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, list):
        return [redact_report(item) for item in value]
    if isinstance(value, dict):
        return {key: redact_report(item) for key, item in value.items()}
    return value


def css_unescape(value):
    def decode(match):
        escape = match[0][1:].rstrip(CSS_WHITESPACE)
        if not re.fullmatch(r"[0-9a-f]{1,6}", escape, re.I):
            return match[0][1:]
        code = int(escape, 16)
        return chr(code) if 0 < code <= 0x10ffff and not 0xd800 <= code <= 0xdfff else "\ufffd"

    return re.sub(CSS_ESCAPE, decode, value, flags=re.I | re.ASCII)


def blank(match):
    return re.sub(r"[^\n]", " ", match.group())


def quoted_comments(text):
    return re.sub(QUOTED + r"|/\*[\s\S]*?\*/", lambda m: blank(m) if m[0].startswith("/*") else m[0], text, flags=re.S)


def linked(info):
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def windows_drive_type(anchor):
    from ctypes import WinDLL, c_uint, c_wchar_p

    drive_type = WinDLL("kernel32").GetDriveTypeW
    drive_type.argtypes = (c_wchar_p,)
    drive_type.restype = c_uint
    return drive_type(anchor)


def scan_root(argument):
    # Check the raw spelling before pathlib can normalize a UNC or device path.
    spelling = os.fspath(argument).replace("\\", "/")
    if spelling.startswith("//") or re.match(r"^[a-zA-Z][\w+.-]*://", spelling):
        raise ValueError("UNC and device scan roots are unsupported")
    path = Path(argument)
    if ".." in path.parts:
        raise ValueError("scan root must not contain '..'")
    if os.name == "nt" and path.drive and not path.root:
        raise ValueError("drive-relative scan roots are unsupported")
    path = path.absolute()
    if os.name == "nt" and (
        not re.fullmatch(r"[a-zA-Z]:\\", path.anchor)
        or windows_drive_type(path.anchor) not in {2, 3, 5, 6}
    ):
        raise ValueError("scan root must be on a local Windows drive")
    for ancestor in (*reversed(path.parents), path):
        if linked(ancestor.lstat()):
            raise ValueError("scan root must not contain symbolic links or reparse points")
    if not path.is_dir():
        raise ValueError("scan root must be a directory")
    return path.resolve(strict=True)


def hidden_path(name, info):
    return name.startswith(".") or bool(getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_HIDDEN)


def read_source(root, path, *, include_hidden=False):
    relative = path.relative_to(root)
    if not relative.parts or ".." in relative.parts:
        raise ValueError("source path escapes scan root")
    if secret_filename(relative.name):
        raise ValueError("potential credential file")
    current = root
    for part in relative.parts:
        current = current / part
        info = current.lstat()
        if linked(info):
            raise ValueError("symbolic link or reparse point")
        if not include_hidden and hidden_path(part, info):
            raise ValueError("hidden path omitted (use --include-hidden to include it)")
    path.resolve(strict=True).relative_to(root)
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("source is not a regular file")
    if info.st_size > MAX_SOURCE_BYTES:
        raise ValueError(f"file exceeds the {MAX_SOURCE_BYTES:,}-byte limit")
    with path.open("rb") as stream:
        content = stream.read(MAX_SOURCE_BYTES + 1)
    if len(content) > MAX_SOURCE_BYTES:
        raise ValueError(f"file exceeds the {MAX_SOURCE_BYTES:,}-byte limit")
    return content.decode("utf-8-sig")


def android_resource(relative, root_is_res=False):
    return (
        (len(relative.parts) == 2 and root_is_res or len(relative.parts) >= 3 and relative.parts[-3] == "res")
        and relative.suffix.lower() == ".xml"
        and (
            re.fullmatch(r"layout(?:-.+)?", relative.parts[-2])
            or (re.fullmatch(r"values(?:-.+)?", relative.parts[-2]) and relative.name == "colors.xml")
        )
    )


@dataclass
class Source:
    file: str
    text: str
    lines: list = field(init=False)

    def __post_init__(self):
        self.lines = [m.start() for m in re.finditer("\n", self.text)]

    def line(self, offset):
        return bisect_right(self.lines, offset - 1) + 1


def load_sources(root, report, *, include_hidden=False):
    sources = []
    attempted = 0
    if not include_hidden and hidden_path(root.name, root.lstat()):
        report.skip("SOURCE", "Hidden scan root omitted (use --include-hidden to include it).", ".")
        return sources

    def walk_error(error):
        path = Path(error.filename)
        report.skip("SOURCE", "Directory could not be read.", path.relative_to(root).as_posix())

    for directory, dirs, names in os.walk(root, followlinks=False, onerror=walk_error):
        current = Path(directory)
        safe_dirs = []
        for name in sorted(dirs):
            if name.casefold() in IGNORED:
                continue
            child = current / name
            try:
                info = child.lstat()
                if not include_hidden and hidden_path(name, info):
                    report.skip("SOURCE", "Hidden directory omitted (use --include-hidden to include it).",
                                child.relative_to(root).as_posix())
                    continue
                if linked(info):
                    raise ValueError
            except (OSError, ValueError):
                report.skip("SOURCE", "Linked or unreadable directory omitted.", child.relative_to(root).as_posix())
                continue
            safe_dirs.append(name)
        dirs[:] = safe_dirs
        for name in sorted(names):
            path = current / name
            relative = path.relative_to(root)
            if secret_filename(name):
                report.skip("SECRET-FILE", "Potential credential file omitted.", relative.as_posix())
                continue
            if not include_hidden and name.startswith("."):
                report.skip("SOURCE", "Hidden file omitted (use --include-hidden to include it).", relative.as_posix())
                continue
            if (path.suffix.lower() not in WEB | SCRIPTS and not name.lower().endswith(".blade.php")
                    and not android_resource(relative, root.name == "res")):
                continue
            if attempted == MAX_SOURCE_FILES:
                report.skip("SOURCE", f"File limit of {MAX_SOURCE_FILES:,} reached. Remaining source paths were omitted.",
                            relative.as_posix())
                return sources
            attempted += 1
            try:
                sources.append(Source(relative.as_posix(), read_source(root, path, include_hidden=include_hidden)))
            except UnicodeError:
                report.skip("SOURCE", "File omitted because it could not be decoded as UTF-8.", relative.as_posix())
            except ValueError as error:
                report.skip("SOURCE", f"File omitted ({error}).", relative.as_posix())
            except OSError:
                report.skip("SOURCE", "File could not be read.", relative.as_posix())
    return sources


@dataclass
class Report:
    findings: list = field(default_factory=list)
    not_checked: list = field(default_factory=list)
    _finding_keys: set = field(default_factory=set, init=False, repr=False)
    _skip_keys: set = field(default_factory=set, init=False, repr=False)

    def add(self, code, severity, file, line, measured, condition, suggestion, *, heuristic=False, candidate=None):
        finding = dict(code=code, severity=severity, file=file, line=line, measured=measured,
                       condition=condition, suggestion=suggestion)
        if heuristic:
            finding["heuristic"] = True
        if candidate:
            finding["candidate"] = candidate
        key = tuple(finding.items())
        if key not in self._finding_keys:
            self._finding_keys.add(key)
            self.findings.append(finding)

    def skip(self, code, reason, file=None, line=None):
        entry = dict(code=code, reason=reason)
        if file is not None:
            entry["file"] = file
        if line is not None:
            entry["line"] = line
        key = tuple(entry.items())
        if key not in self._skip_keys:
            self._skip_keys.add(key)
            self.not_checked.append(entry)


@dataclass
class Declaration:
    name: str
    value: str
    line: int


@dataclass
class Rule:
    file: str
    selector: str
    context: tuple
    declarations: list = field(default_factory=list)
    tag: str = ""
    attrs: dict = field(default_factory=dict)
    uncertainty: str = ""
    component: bool = False
    element: object = None

    @property
    def props(self):
        return {name: item for name, (item, _) in declaration_cascade(self.declarations).items()}


def declaration_priority(value):
    for token in PRIORITY_TOKEN.finditer(value):
        if token[1] and css_unescape(token[1]).lower() == "important":
            return value[:token.start()].rstrip(CSS_WHITESPACE), True
    return value, False


def declaration_cascade(declarations, shorthands=None):
    values = {}
    for item in declarations:
        value, important = declaration_priority(item.value)
        for name in (shorthands or {}).get(item.name, (item.name,)):
            if important or not values.get(name, (None, False))[1]:
                values[name] = (Declaration(item.name, value, item.line), important)
    return values


def declaration(source, statement, offset):
    match = re.fullmatch(r"\s*([$\w-]+)\s*:\s*(.*?)\s*", statement, re.S)
    if match and match[2]:
        name = match[1] if match[1].startswith(("--", "$")) else match[1].lower()
        return Declaration(name, match[2], source.line(offset + match.start(1)))
    return None


def css_rules(source, fragment, offset):
    fragment = quoted_comments(fragment)
    root = Rule(source.file, "", ())
    stack = [root]
    rules = [root]
    start = depth = 0
    for match in CSS_PART.finditer(fragment):
        char = match[0]
        if char in ("(", "["):
            depth += 1
        elif char in (")", "]"):
            depth = max(0, depth - 1)
        elif depth or char not in ("{", "}", ";"):
            continue
        else:
            statement = fragment[start:match.start()].strip()
            parent = stack[-1]
            if char == "{":
                if parent.selector:
                    reason = "Nested CSS or SCSS requires the generated cascade."
                    parent.uncertainty = reason
                    if statement.startswith("@"):
                        child = Rule(source.file, parent.selector, (*parent.context, statement), uncertainty=reason)
                    else:
                        selector = ", ".join(inner.replace("&", outer) if "&" in inner else f"{outer} {inner}"
                                             for outer in split_selectors(parent.selector) for inner in split_selectors(statement))
                        child = Rule(source.file, selector, parent.context, uncertainty=reason)
                elif statement.startswith("@"):
                    child = Rule(source.file, parent.selector, (*parent.context, statement))
                else:
                    child = Rule(source.file, statement, parent.context)
                stack.append(child)
                rules.append(child)
            else:
                item = declaration(source, fragment[start:match.start()], offset + start)
                if item:
                    parent.declarations.append(item)
                elif re.match(r"@(?:import|use|forward)\b", statement, re.I):
                    line = source.line(offset + start + len(fragment[start:match.start()]) - len(fragment[start:match.start()].lstrip()))
                    rules.append(Rule(source.file, "*", parent.context, [Declaration("@dependency", "", line)],
                                      uncertainty="Imported styles were not resolved."))
                if char == "}" and len(stack) > 1:
                    stack.pop()
            start = match.end()
    item = declaration(source, fragment[start:], offset + start)
    if item:
        stack[-1].declarations.append(item)
    for rule in stack[1:]:
        rule.uncertainty = "Unclosed CSS block requires parser recovery."
    return [rule for rule in rules if rule.declarations or
            rule.context and PROPERTY_REGISTRATION.fullmatch(rule.context[-1])]


def selector_tokens(selector):
    """Yield the spans of top-level delimiters and complete selector groups."""
    depth = 0
    for token in SELECTOR_TOKEN.finditer(selector):
        value = token[0]
        if value in ("(", "["):
            if not depth:
                start = token.start()
            depth += 1
        elif depth:
            if value in (")", "]"):
                depth -= 1
                if not depth:
                    yield start, token.end()
        else:
            yield token.span()
    if depth:
        yield start, len(selector)


def split_selector_at(selector, separator, *, keep_combinators=False):
    start = 0
    for left, right in selector_tokens(selector):
        delimiter = selector[left:right]
        if separator.fullmatch(delimiter):
            part = selector[start:left].strip(CSS_WHITESPACE)
            if part:
                yield part
            if keep_combinators and not delimiter.isspace():
                yield delimiter
            start = right
    part = selector[start:].strip(CSS_WHITESPACE)
    if part:
        yield part


def split_selectors(selector):
    return list(split_selector_at(selector, SELECTOR_COMMA))


def selector_surface(selector):
    # Keep offsets and the opening parenthesis for pseudo-class detection.
    pieces = []
    start = 0
    for left, right in selector_tokens(selector):
        if selector[left] in "([\"'`":
            pieces.append(selector[start:left])
            prefix = "(" if selector[left] == "(" else ""
            pieces.append(prefix.ljust(right - left))
            start = right
    pieces.append(selector[start:])
    return "".join(pieces)


def finite_number(raw):
    if len(raw) > 64:
        return None
    result = float(raw)
    return result if isfinite(result) else None


def css_number(raw):
    match = NUMBERS.fullmatch(raw)
    if match:
        number = finite_number(match[1])
        if number is not None:
            return number, bool(match[2])
    return None


def color(value, *, android=False):
    value = value.strip(CSS_WHITESPACE).lower()
    value = COLORS.get(value, value) if not android else value
    if re.fullmatch(r"#[0-9a-f]{3,8}", value):
        digits = value[1:]
        if len(digits) in (3, 4):
            digits = "".join(char * 2 for char in digits)
        if len(digits) not in (6, 8):
            return None
        if android and len(digits) == 8:
            digits = digits[2:] + digits[:2]
        return tuple(int(digits[i:i + 2], 16) / 255 for i in range(0, len(digits), 2)) + (
            (1.0,) if len(digits) == 6 else ()
        )
    match = re.fullmatch(r"(rgba?|hsla?)\((.*)\)", value, re.S)
    if not match or android:
        return None
    args = match[2]
    if "," in args:
        parts = [part.strip(CSS_WHITESPACE) for part in args.split(",")]
        if len(parts) not in (3, 4) or "/" in args:
            return None
        channels, alpha = parts[:3], parts[3] if len(parts) == 4 else "1"
    else:
        main, slash, opacity = args.partition("/")
        channels = re.split(r"[ \t\n\r\f]+", main.strip(CSS_WHITESPACE))
        alpha = opacity.strip(CSS_WHITESPACE) if slash else "1"
        if len(channels) != 3:
            return None

    def channel(parsed, scale):
        number, percent = parsed
        return max(0.0, min(1.0, number / (100 if percent else scale)))

    opacity = css_number(alpha)
    if opacity is None:
        return None
    opacity = channel(opacity, 1)
    if match[1].startswith("rgb"):
        rgb = [css_number(part) for part in channels]
        if None in rgb or ("," in args and len({part[1] for part in rgb}) != 1):
            return None
        return tuple(channel(part, 255) for part in rgb) + (opacity,)
    hue = re.fullmatch(rf"({WORD})(deg|grad|rad|turn)?", channels[0])
    sl = [css_number(part) for part in channels[1:]]
    angle = finite_number(hue[1]) if hue else None
    if angle is None or any(part is None or not part[1] for part in sl):
        return None
    turns = angle / {None: 360, "deg": 360, "grad": 400, "rad": 6.283185307179586, "turn": 1}[hue[2]]
    rgb = hls_to_rgb(turns % 1, channel(sl[1], 1), channel(sl[0], 1))
    return rgb + (opacity,)


def composite(foreground, background):
    opacity = foreground[3]
    return tuple(f * opacity + b * (1 - opacity) for f, b in zip(foreground[:3], background[:3])) + (1.0,)


def contrast_ratio(foreground, background):
    """Compare RGBA colors on an opaque background using WCAG relative luminance."""
    if isinstance(foreground, str):
        foreground = color(foreground)
    if isinstance(background, str):
        background = color(background)
    if foreground is None or background is None or background[3] < 1:
        return None

    def luminance(rgb):
        linear = [v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4 for v in rgb[:3]]
        return sum(weight * component for weight, component in zip((0.2126, 0.7152, 0.0722), linear))

    lighter, darker = sorted((luminance(composite(foreground, background)), luminance(background)), reverse=True)
    return (lighter + 0.05) / (darker + 0.05)


def resolve_value(value, tokens):
    seen = set()
    for _ in range(128):
        value = value.strip()
        match = TOKEN_REF.fullmatch(value)
        if not match:
            return value
        name = match[1] or match[3]
        value = tokens.get(name, match[2])
        if value is None or name in seen:
            break
        seen.add(name)
    return None


def token_references(value):
    return {css_unescape(match[1]) if match[1] else match[2]
            for match in TOKEN_USE.finditer(value) if match[1] or match[2]}


def registered_properties(rules):
    registered = set()
    for rule in rules:
        for scope in rule.context:
            match = PROPERTY_REGISTRATION.fullmatch(scope)
            if match and (name := css_unescape(match[1])).startswith("--"):
                registered.add(name)
    return registered


def token_dependents(rules, names):
    if not names:
        return names
    consumers = defaultdict(set)
    for rule in rules:
        for item in rule.declarations:
            if item.name.startswith(("--", "$")):
                for reference in token_references(item.value):
                    consumers[reference].add(item.name)
    affected = set(names)
    pending = list(names)
    for name in pending:
        aliases = consumers[name] - affected
        pending.extend(aliases)
        affected.update(aliases)
    return affected


def dimension(value, unit):
    match = DIMENSION.fullmatch(value.strip()) if value else None
    if match:
        number = finite_number(match[1])
        if (match[2] or "").lower() == unit or (match[2] is None and number == 0):
            return number
    return None


CALC_PX = re.compile(rf"calc\(\s*({WORD}px)\s*((?:[ \t\r\n\f]+[+-][ \t\r\n\f]+{WORD}px)*)\s*\)", re.I | re.ASCII)
CALC_TERM = re.compile(rf"([+-])\s+({WORD}px)", re.I | re.ASCII)


def pixels(value):
    number = dimension(value, "px")
    if number is not None:
        return number
    match = CALC_PX.fullmatch(value.strip()) if value else None
    if not match:
        return None
    number = dimension(match[1], "px")
    if number is None:
        return None
    for sign, term in CALC_TERM.findall(match[2]):
        operand = dimension(term, "px")
        if operand is None:
            return None
        number += operand if sign == "+" else -operand
        if not isfinite(number):
            return None
    return number


def inspect_contrast(report, file, line, foreground, background, minimum, condition, *, android=False):
    fg = color(foreground, android=android) if foreground else None
    bg = color(background, android=android) if background else None
    ratio = contrast_ratio(fg, bg)
    if ratio is None:
        report.skip("CONTRAST", f"Color pair or opaque backing could not be resolved {condition}.", file, line)
        return
    if ratio < minimum:
        measured = f"{ratio:.2f}:1 ({foreground} on {background}, required {minimum:.1f}:1)"
        report.add("CONTRAST", "medium", file, line, measured, condition,
                   f"Adjust the text or background to reach at least {minimum:.1f}:1.")


TAG_PART = re.compile(QUOTED + r"|[{}<>]", re.S)
ATTR_NAME = re.compile(r"[^\s=/>{]+")
TEMPLATE = re.compile(r"\{\{[\s\S]*?\}\}|\{%[\s\S]*?%\}|\{#[\s\S]*?#\}|<%[\s\S]*?%>")
TEMPLATE_MARKER = "\ue000"
SCRIPT_REGION = re.compile(r"<script\b[^>]*>(.*?)</script\s*>", re.I | re.S)
SCRIPT_COMMENTS = re.compile(QUOTED + r"|/\*[\s\S]*?\*/|//[^\n]*", re.S)
NAME_MUTATION = re.compile(r"aria-label(?:ledby)?|\.ariaLabel(?:ledByElements)?\b", re.I)
FOCUS_MUTATION = re.compile(r"\b(?:classList|className|outline(?:Color|Width|Style)?|boxShadow)\b|"
                            r"\.focus\s*\(|setAttribute\s*\(\s*['\"](?:class|style|tabindex)['\"]", re.I)
THEME_ATTRIBUTE = re.compile(QUOTED + r"|(\[\s*data-(?:theme|palette)(?=[\s~|^$*=\]]))", re.I | re.S)
THEME_NAME = r"(?:dark|midnight|night|theme)(?:mode|theme|dark|midnight|night)?"
THEME_CLASS = re.compile(rf"(?:^|[-_]){THEME_NAME}(?:$|[-_])", re.I)
SELECTOR_CLASS = re.compile(QUOTED + r"|\.([\w-]+)", re.S)
THEME_SCRIPT = re.compile(
    r"\bdataset\s*(?:\.\s*(?:theme|palette)\b|\[\s*['\"](?:theme|palette)['\"]\s*\])"
    r"|\b(?:setAttribute|toggleAttribute|removeAttribute)\s*\(\s*['\"]data-(?:theme|palette)['\"]"
    r"|\bmatchMedia\s*\(\s*['\"`]\s*\(\s*prefers-color-scheme\s*:\s*dark\b"
    r"|\b(?:classList\s*\.\s*(?:add|remove|toggle|replace)\s*\(|className\s*=|"
    r"setAttribute\s*\(\s*['\"]class['\"]\s*,)\s*"
    rf"(?:(?:['\"`][\w -]*['\"`]\s*,\s*)*['\"`][\w -]*(?<![a-z0-9]){THEME_NAME}(?![a-z0-9])|"
    rf"(?:{THEME_NAME}|palette|isDark)(?:Class|Name)?\b)", re.I)
VOID_TAGS = set("area base br col embed hr img input link meta param source track wbr".split())
HIDDEN_CLASS = re.compile(r"\.(?:visually[-_]?hidden|sr[-_]?only|screen[-_]?reader[-_]?only)(?![\w-])", re.I)
CONTROL = re.compile(r"""(?:^|[\s>+~])(?:button|a)(?=$|[.#:\[\s>+~])|\[\s*role\s*=\s*['"]?button['"]?\s*\]""", re.I)
DARK_SELECTOR = re.compile(r"""(?:\.dark(?:-mode|-theme)?(?![\w-])|\[\s*(?:data-(?:theme|mode|color-scheme)|color-scheme)\s*=\s*['"]?dark['"]?\s*\])""", re.I)
DARK_MEDIA = re.compile(r"prefers-color-scheme\s*:\s*dark", re.I)
REDUCED_MEDIA = re.compile(r"prefers-reduced-motion\s*(?::\s*reduce)?\s*\)", re.I)
COLOR_PROPERTIES = {"color", "background", "background-color", "border-color", "outline-color", "fill", "stroke"}
PSEUDO_DECORATION = re.compile(r"(?<!:):{1,2}(?:before|after)(?![\w-])", re.I)
FOCUS_STATE = re.compile(r":focus(?:-visible|-within)?(?![\w-])", re.I)
BACKGROUND = {"background": ("background-color", "background-image")}
OUTLINE = {"outline": ("outline-width", "outline-style", "outline-color")}
OUTLINE_STYLES = set("none hidden auto dotted dashed solid double groove ridge inset outset".split())
ALTERNATIVE_FOCUS = re.compile(r"(?:background|border|box-shadow|color|fill|stroke|text-decoration)(?:-|$)")
CSS_GROUPS = re.compile(QUOTED + r"|[()]|[, \t\n\r\f]+", re.S)
BACKGROUND_WORDS = set("none repeat no-repeat repeat-x repeat-y round space scroll fixed local left right top bottom center "
                       "cover contain auto border-box padding-box content-box /".split())


def split_css(value, *, commas=False):
    parts = []
    depth = start = 0
    for token in CSS_GROUPS.finditer(value):
        if token[0] == "(":
            depth += 1
        elif token[0] == ")":
            depth -= 1
        elif depth == 0 and token[0][0] in CSS_WHITESPACE + "," and (not commas or "," in token[0]):
            part = value[start:token.start()].strip(CSS_WHITESPACE)
            if part:
                parts.append(part)
            if commas:
                parts.extend([""] * (token[0].count(",") - (1 if part else 0)))
            start = token.end()
    end = value[start:].strip(CSS_WHITESPACE)
    if end or commas:
        parts.append(end)
    return parts


def background_values(cascade, palette):
    fill = image = None
    for name, (item, _) in cascade.items():
        if name not in BACKGROUND["background"]:
            continue
        resolved = resolve_value(item.value, palette)
        value = (resolved or "").lower()
        if item.name == "background":
            if color(value) is not None or value in {"currentcolor", "none", "initial", "unset"}:
                fill_value = "transparent" if value in {"none", "initial", "unset"} else resolved
                image_state = "none"
            else:
                layers = split_css(value, commas=True)
                last_layer = split_css(layers[-1])
                colors = [part for part in last_layer if color(part) is not None or part == "currentcolor"]
                fill_value = colors[0] if len(colors) == 1 else None
                if IMAGE.search(value):
                    image_state = "image"
                elif all(layer and all(part in BACKGROUND_WORDS or part in colors or DIMENSION.fullmatch(part)
                                       for part in split_css(layer)) for layer in layers):
                    image_state = "none"
                    fill_value = fill_value or "transparent"
                else:
                    image_state = "unknown"
        else:
            fill_value = "transparent" if value in {"initial", "unset"} else resolved
            image_state = ("none" if value in {"initial", "unset"} or all(layer == "none" for layer in split_css(value, commas=True)) else
                           "image" if IMAGE.search(value) else "unknown")
        if name == "background-color":
            fill = fill_value
        else:
            image = image_state
    return fill, image


def source_styles(source):
    if Path(source.file).suffix.lower() in CSS:
        fragment = source.text
        if source.file.lower().endswith(".scss"):
            pattern = QUOTED + r"|/\*[\s\S]*?\*/|//[^\n]*"
            fragment = re.sub(pattern, lambda m: blank(m) if m[0].startswith("//") else m[0], fragment, flags=re.S)
        return css_rules(source, fragment, 0)
    markup = re.sub(r"<!--[\s\S]*?-->", blank, source.text)
    return [replace(rule, component=(source.file.lower().endswith(".svelte") or
                                    source.file.lower().endswith(".vue") and bool(re.search(r"\bscoped\b", match[0][:match.start(1) - match.start()]))))
            for match in STYLE_REGION.finditer(markup) for rule in css_rules(source, match[1], match.start(1))]


@dataclass
class Element:
    tag: str
    attrs: dict
    start: int
    parent: object
    text: list = field(default_factory=list)
    children: list = field(default_factory=list)
    templated: bool = False
    file: str = ""
    line: int = 0


def tag_end(text, start):
    depth = 0
    for token in TAG_PART.finditer(text, start):
        if token[0] == "{":
            depth += 1
        elif token[0] == "}":
            depth -= 1
        elif depth == 0 and token[0] in ("<", ">"):
            return token.start() if token[0] == ">" else None
    return None


def attribute_value(text, start, end):
    char = text[start]
    if char in "\"'":
        token = TAG_PART.match(text, start, end)
        if token:
            return token[0][1:-1], start + 1, token.end(), False
    if char == "{":
        depth = 0
        for token in TAG_PART.finditer(text, start, end):
            if token[0] == "{":
                depth += 1
            elif token[0] == "}":
                depth -= 1
                if depth == 0:
                    return text[start + 1:token.start()], start + 1, token.end(), True
    match = re.match(r"[^\s>]+", text[start:end])
    return match[0], start, start + len(match[0]), False


def attributes(text, start, end):
    values = {}
    while start < end:
        if text[start].isspace() or text[start] == "/":
            start += 1
            continue
        if text[start] == "{":
            value, offset, start, _ = attribute_value(text, start, end)
            if value.lstrip().startswith("..."):
                values["..."] = (value, offset, True)
            continue
        match = ATTR_NAME.match(text, start, end)
        if not match:
            start += 1
            continue
        name = match[0].lower()
        start = match.end()
        while start < end and text[start].isspace():
            start += 1
        value, offset, dynamic = "", start, False
        if start < end and text[start] == "=":
            start += 1
            while start < end and text[start].isspace():
                start += 1
            if start < end:
                value, offset, start, dynamic = attribute_value(text, start, end)
        if name.startswith((":", "v-bind:")):
            name, dynamic = name.split(":", 1)[1], True
        values[name] = (value, offset, dynamic)
    return values


def parse_elements(source):
    text = re.sub(r"<!--[\s\S]*?-->", blank, source.text)
    text = re.sub(r"<(script|style)\b[^>]*>[\s\S]*?</\1\s*>", blank, text, flags=re.I)
    suffix = Path(source.file).suffix.lower()
    jsx = suffix in {".jsx", ".tsx"}
    text = re.sub(r"\{\s*/\*[\s\S]*?\*/\s*\}", blank, text) if jsx else text
    if not jsx:
        text = TEMPLATE.sub(lambda match: re.sub(r"[^\n]", TEMPLATE_MARKER, match[0]), text)
    templated = TEMPLATE_MARKER in text
    elements = []
    stack = []
    cursor = 0
    while match := TAG.search(text, cursor):
        end = tag_end(text, match.end())
        if end is None:
            cursor = match.end()
            continue
        if stack:
            stack[-1].text.append(text[cursor:match.start()])
        cursor = end + 1
        tag = match[1]
        if not jsx:
            tag = tag.lower()
        if text[match.start() + 1] == "/":
            for index in range(len(stack) - 1, -1, -1):
                if stack[index].tag == tag:
                    del stack[index:]
                    break
            continue
        body_end = end - 1 if text[end - 1] == "/" else end
        attrs = attributes(text, match.end(), body_end)
        attrs = {name: (value, offset, dynamic or TEMPLATE_MARKER in value or (suffix == ".svelte" and "{" in value))
                 for name, (value, offset, dynamic) in attrs.items()}
        for name in list(attrs):
            if TEMPLATE_MARKER in name:
                attrs["..."] = ("", attrs.pop(name)[1], True)
        if "v-bind" in attrs:
            attrs["..."] = attrs["v-bind"]
        node = Element(tag, attrs, match.start(), stack[-1] if stack else None,
                       templated=templated, file=source.file, line=source.line(match.start()))
        elements.append(node)
        if node.parent:
            node.parent.children.append(node)
        if tag not in VOID_TAGS and end == body_end:
            stack.append(node)
    return elements


def attr(node, name):
    item = node.attrs.get(name)
    return item[0].strip() if item and (not item[2] or item[0].strip() not in ("null", "undefined", "''", '""')) else ""


def classes(node):
    name = "class" if "class" in node.attrs else "classname"
    value = attr(node, name)
    if dynamic_attribute(node, name) and TEMPLATE_MARKER not in value:
        return set()
    return {part for part in unescape(value).split() if re.fullmatch(r"[\w-]+", part)}


def dynamic_attribute(node, name):
    return node.attrs.get(name, (None, None, False))[2]


def visually_absent(props, palette):
    masks = {"display": {"none"}, "visibility": {"hidden", "collapse"}, "content-visibility": {"hidden"}, "opacity": {"0"}}
    return any(name in props and (resolve_value(props[name].value, palette) or "").lower() in values
               for name, values in masks.items())


def inline_hidden(node, *, rendered=False):
    if dynamic_attribute(node, "style"):
        return False
    style = attr(node, "style")
    if not style:
        return False
    source = Source("inline", style)
    styles = css_rules(source, style, 0)
    if not styles:
        return False
    props = styles[0].props
    if not rendered:
        props.pop("opacity", None)
    return visually_absent(props, {})


def hidden_element(node):
    return (
        (not dynamic_attribute(node, "aria-hidden") and attr(node, "aria-hidden").lower() == "true")
        or ("hidden" in node.attrs and not dynamic_attribute(node, "hidden"))
        or inline_hidden(node)
    )


def inline_rule(source, node):
    style = node.attrs.get("style")
    if not style:
        return None
    value, offset, dynamic = style
    rule = Rule(source.file, f"inline <{node.tag}>", (), tag=node.tag, attrs=node.attrs, element=node)
    if not dynamic:
        rule.declarations = [item for css in css_rules(source, value, offset) for item in css.declarations]
    elif re.fullmatch(r"\s*\{[\s\S]*\}\s*", value):
        pattern = re.compile(
            r"""[,{]\s*(['"]?)([\w-]+)\1\s*:\s*(?:"([^"]*)"|'([^']*)'|(-?\d+(?:\.\d+)?))\s*(?=[,}])"""
        )
        for match in pattern.finditer(value):
            name = re.sub(r"[A-Z]", lambda m: "-" + m[0].lower(), match[2])
            literal = match[3] if match[3] is not None else match[4]
            if literal is None:
                literal = match[5] if name in {"font-weight", "opacity", "line-height", "z-index"} else match[5] + "px"
            rule.declarations.append(Declaration(name, literal, source.line(offset + match.start(2))))
        if "..." in value or len(rule.declarations) != len(re.findall(r"(?:^\s*\{|,)\s*[^,{}]+:", value)):
            rule.uncertainty = "Dynamic or partially resolved inline style."
    return rule if rule.declarations else None


def inspect_markup(source, elements, report, *, dynamic_names=False):
    templated = Path(source.file).suffix.lower() != ".html"
    ids = defaultdict(list)
    labels = defaultdict(list)
    has_dynamic_id = False
    has_dynamic_label = False
    for node in elements:
        if dynamic_attribute(node, "id") or "..." in node.attrs:
            has_dynamic_id = True
        elif attr(node, "id"):
            ids[unescape(attr(node, "id"))].append(node)
        if node.tag == "label":
            if any(dynamic_attribute(node, name) for name in ("for", "htmlfor")) or "..." in node.attrs:
                has_dynamic_label = True
            else:
                labels[unescape(attr(node, "for") or attr(node, "htmlfor"))].append(node)

    def literal(node, name):
        if dynamic_attribute(node, name):
            return None
        return bool(unescape(attr(node, name)).strip())

    def accessible_name(node, *, content=False, include_hidden=False, follow_refs=True, ignored=None, depth=0):
        # True is a static name, False is missing, None needs a rendered tree.
        if depth >= 64 or "..." in node.attrs:
            return None
        if follow_refs:
            if dynamic_attribute(node, "aria-labelledby"):
                return None
            refs = []
            for ref in unescape(attr(node, "aria-labelledby")).split():
                matches = ids[ref]
                if len(matches) > 1 or (not matches and has_dynamic_id):
                    return None
                if matches:
                    target = matches[0]
                    ancestor = target
                    while ancestor and not hidden_element(ancestor):
                        if any(dynamic_attribute(ancestor, name) for name in ("aria-hidden", "hidden", "style")):
                            return None
                        ancestor = ancestor.parent
                    refs.append(accessible_name(target, content=True, include_hidden=bool(ancestor),
                                                follow_refs=False, depth=depth + 1))
            if refs:
                return None if None in refs else any(refs)
        label = literal(node, "aria-label")
        if label is not False:
            return label
        if node.tag == "img" or (node.tag == "input" and attr(node, "type").lower() == "image"):
            alt = literal(node, "alt")
            if alt is not False or "alt" in node.attrs:
                return alt
        if node.tag == "input" and attr(node, "type").lower() == "button":
            value = literal(node, "value")
            if value is not False:
                return value
        uncertain = False
        if content:
            text = "".join(node.text)
            if TEMPLATE_MARKER in text or (templated and (re.search(r"[{}]", text) or set(node.attrs) & {"v-text", "v-html"})):
                return None
            if templated and (node.tag[0].isupper() or "-" in node.tag or node.tag in {"slot", "component"}):
                return None
            if unescape(text).strip():
                return True
            for child in node.children:
                if child is ignored or (not include_hidden and hidden_element(child)):
                    continue
                child_name = accessible_name(child, content=True, include_hidden=include_hidden,
                                             follow_refs=follow_refs, ignored=ignored, depth=depth + 1)
                if child_name is True and not any(dynamic_attribute(child, name) for name in ("aria-hidden", "hidden", "style")) and not (
                    templated and set(child.attrs) & {"v-if", "v-else-if", "v-else", "v-for", "v-show"}
                ):
                    return True
                uncertain |= child_name is not False
        title = literal(node, "title")
        return None if uncertain else title

    hidden = set()
    for node in elements:
        line = node.line
        if hidden_element(node) or id(node.parent) in hidden:
            hidden.add(id(node))
            continue
        context = f"When <{node.tag}> is rendered."
        role = attr(node, "role")
        input_type = attr(node, "type").lower()
        issue = None
        if node.tag == "img" and "alt" not in node.attrs and role not in {"presentation", "none"}:
            issue = ("ALT", "<img> has no alt", "Supply meaningful alt text or an empty alt for a decorative image.")
        button = node.tag == "button" or role == "button"
        named = accessible_name(node, content=button) if button or node.tag in {"input", "select", "textarea"} else False
        if node.tag in {"input", "select", "textarea"} and input_type not in {"hidden", "button", "submit", "reset", "image"}:
            parent = node.parent
            while parent and parent.tag != "label":
                parent = parent.parent
            if named is False:
                attached = list(labels.get(unescape(attr(node, "id")), ())) if attr(node, "id") else []
                if parent:
                    attached.append(parent)
                names = [accessible_name(label, content=True, ignored=node) for label in attached]
                named = True if True in names else None if None in names or has_dynamic_label or dynamic_attribute(node, "id") else False
            issue = ("LABEL", f"<{node.tag}> has no associated label", "Associate a visible label or supply an accessible name.")
        elif node.tag == "input" and input_type == "image":
            issue = ("LABEL", "Image input has no accessible name", "Give the image input a meaningful alt or accessible name.")
        elif node.tag == "input" and input_type == "button":
            issue = ("LABEL", "Button input has no accessible name", "Give the button input a concise value or accessible name.")
        elif button:
            issue = ("LABEL", "Button has no source text or accessible name", "Give the button visible text or a concise accessible name.")
        if issue:
            code, measured, suggestion = issue
            if (code == "LABEL" and named is None) or "..." in node.attrs:
                report.skip(code, "Verify the accessible name in the rendered accessibility tree.", source.file, line)
            elif code == "ALT" or named is False:
                if code == "LABEL" and dynamic_names:
                    report.skip(code, "JavaScript may supply the accessible name. Inspect the rendered accessibility tree.",
                                source.file, line)
                    report.add(code, "low", source.file, line, measured, context,
                               "Verify the accessible name after JavaScript runs.", candidate="dynamic")
                else:
                    report.add(code, "medium", source.file, line, measured, context, suggestion)
        if node.tag == "meta" and attr(node, "name").lower() == "viewport":
            value = attr(node, "content")
            if re.search(r"\buser-scalable\s*=\s*(?:no|0)(?=$|[,;\s])", value, re.I):
                report.add("FONT", "high", source.file, line, "Viewport declares user-scalable=no",
                           "On a mobile browser that honors the viewport setting.", "Allow users to zoom.")


def dark_rule(rule):
    return bool(DARK_SELECTOR.search(rule.selector) or any(DARK_MEDIA.search(scope) for scope in rule.context))


def theme_selection(rules, elements):
    for rule in rules:
        if not rule.selector or rule.element:
            continue
        if any(match[1] for match in THEME_ATTRIBUTE.finditer(rule.selector)):
            return rule.file, rule.declarations[0].line, "a data-theme or data-palette selector"
        for selector in split_selectors(rule.selector):
            for compound in split_selector_at(selector, SELECTOR_COMBINATOR):
                tag, _ = selector_owner(compound)
                if tag.lower() in {"html", "body"} and any(match[1] and THEME_CLASS.search(match[1])
                                                           for match in SELECTOR_CLASS.finditer(compound)):
                    return rule.file, rule.declarations[0].line, "a theme class on html, body or :root"
    for node in elements:
        if any(name.removeprefix("v-bind:").removeprefix(":") in {"data-theme", "data-palette"} for name in node.attrs):
            return node.file, node.line, "a data-theme or data-palette attribute"
        if node.tag in {"html", "body"} and any(THEME_CLASS.search(name) for name in classes(node)):
            return node.file, node.line, "a theme class on html or body"
    return None


def global_tokens(rules):
    base = defaultdict(set)
    dark = defaultdict(set)
    for rule in rules:
        if rule.uncertainty or rule.component or unsupported_context(rule, "CONTRAST"):
            continue
        selectors = split_selectors(rule.selector)
        for item in rule.props.values():
            if item.name.startswith("$") and not rule.context and not selectors:
                base[(rule.file, item.name)].add(item.value)
            if not item.name.startswith("--"):
                continue
            for selector in selectors:
                root = re.sub(DARK_SELECTOR, "", selector).strip()
                if dark_rule(rule) and root in ("", ":root", "html", "body"):
                    dark[("", item.name)].add(item.value)
                elif not rule.context and selector in (":root", "html", "body"):
                    base[("", item.name)].add(item.value)

    def unique(palette):
        return {key: next(iter(items)) if len(items) == 1 else None for key, items in palette.items()}

    return unique(base), unique(dark)


def selector_tail(selector):
    parts = list(split_selector_at(selector, SELECTOR_COMBINATOR))
    return parts[-1] if parts else ""


def visually_hidden(rule, selector, props):
    if HIDDEN_CLASS.search(selector_surface(selector_tail(selector))):
        return True
    if rule.tag and any(HIDDEN_CLASS.fullmatch("." + name) for name in classes(rule)):
        return True
    width = props.get("width")
    height = props.get("height")
    return bool((props.get("clip") or props.get("clip-path")) and width and height
                and dimension(width.value, "px") in (0, 1) and dimension(height.value, "px") in (0, 1))


def button_target(rule, selectors, controls):
    if rule.tag:
        return rule.tag in {"a", "button"} or attr(rule, "role") == "button"
    for selector in selectors:
        if PSEUDO_DECORATION.search(selector):
            continue
        tail = selector_tail(selector)
        if CONTROL.search(tail):
            return True
        names = set(re.findall(r"\.([\w-]+)", selector_surface(tail)))
        if names and any(names <= known for known in controls):
            return True
    return False


def outline_parts(rule, palette):
    result = {}
    for name, (item, _) in declaration_cascade(rule.declarations, OUTLINE).items():
        if name not in OUTLINE["outline"]:
            continue
        value = (resolve_value(item.value, palette) or "").lower()
        if item.name == "outline" and value and not re.search(r"\bvar\(|^\$|^(?:inherit|revert(?:-layer)?)$", value):
            parts = split_css(value)
            styles = [part for part in parts if part in OUTLINE_STYLES]
            widths = [part for part in parts if DIMENSION.fullmatch(part) or part in {"thin", "medium", "thick"}]
            colors = [part for part in parts if part not in styles and part not in widths]
            if value in {"initial", "unset"}:
                value = {"outline-width": "medium", "outline-style": "none", "outline-color": "currentcolor"}[name]
            elif (any(len(terms) > 1 for terms in (styles, widths, colors)) or any(
                    part != "currentcolor" and color(part) is None for part in colors) or any(
                    part not in {"thin", "medium", "thick"} and (pixels(part) is None or pixels(part) < 0) for part in widths)):
                value = ""
            else:
                value = {"outline-width": next(iter(widths), "medium"), "outline-style": next(iter(styles), "none"),
                         "outline-color": next(iter(colors), "currentcolor")}[name]
        result[name] = (value, item)
    return result


def outline_indicator(parts):
    style, style_item = parts.get("outline-style", (None, None))
    width, width_item = parts.get("outline-width", (None, None))
    shade, color_item = parts.get("outline-color", (None, None))
    parsed = color(shade or "")
    size = DIMENSION.fullmatch(width or "")
    if style in {"none", "hidden", "initial", "unset"}:
        return False, style_item
    if pixels(width) == 0:
        return False, width_item
    if parsed is not None and parsed[3] == 0:
        return False, color_item
    visible = (style in OUTLINE_STYLES and (width in {"thin", "medium", "thick"} or bool(size and dimension(width, "px") is not None))
               and (shade == "currentcolor" or bool(parsed and parsed[3] == 1)))
    return bool(visible), None


def focus_owner(selector):
    match = FOCUS_STATE.search(selector)
    return selector[:match.start()] if match else selector


def inspect_focus(rule, selectors, parts, focus, palette, elements, report, scope, dynamic_focus):
    visible, removed = outline_indicator(parts)
    if removed is None:
        if parts and not visible and any(item.name != "outline-offset" for _, item in parts.values()):
            item = next(iter(parts.values()))[1]
            report.skip("FOCUS", "Resolve the outline in the rendered focus state.", rule.file, item.line)
        return
    important = any(item.line == removed.line and item.name == removed.name and declaration_priority(item.value)[1]
                    for item in rule.declarations)
    shadow = rule.props.get("box-shadow")
    shadow_value = resolve_value(shadow.value, palette) if shadow else "none"
    ring = False
    for layer in split_css(shadow_value or "", commas=True):
        lengths = [pixels(part) for part in split_css(layer) if pixels(part) is not None]
        ring |= len(lengths) == 4 and lengths[:2] == [0, 0] and lengths[3] > 0
    missing, alternatives = [], []
    for selector in selectors:
        candidates = focus[focus_owner(selector)]
        if any(visible and (not important or strong) and (not context or context == rule.context)
               for visible, strong, context, _ in candidates):
            continue
        possible = ring or shadow_value is None or any(
            alternate or not visible or not important or strong for visible, strong, _, alternate in candidates)
        (alternatives if possible else missing).append(selector)
    if alternatives:
        report.skip("FOCUS", f"Verify the visibility of the focus styling for {', '.join(alternatives)}{scope}.", rule.file, removed.line)
    if missing:
        programmatic = []
        for selector in missing:
            nodes = [node for node in elements if matches_element(focus_owner(selector), node)]
            if nodes and all(attr(node, "tabindex") == "-1" or ("tabindex" not in node.attrs and node.tag not in
                    {"a", "button", "input", "select", "textarea", "summary", "iframe"} and "contenteditable" not in node.attrs)
                    for node in nodes):
                programmatic.append(selector)
        if programmatic or dynamic_focus:
            report.skip("FOCUS", "Verify keyboard reachability and focus styling after JavaScript runs.", rule.file, removed.line)
        if programmatic and not dynamic_focus:
            missing = [selector for selector in missing if selector not in programmatic]
        if not missing:
            return
        report.add("FOCUS", "low" if dynamic_focus else "high", rule.file, removed.line, f"{removed.name}: {removed.value}",
                   f"Navigate by keyboard to {', '.join(missing)}{scope}.",
                   ("Verify keyboard reachability and the indicator after JavaScript runs." if dynamic_focus else
                    "Restore the outline or supply a visible :focus-visible style."), candidate="dynamic" if dynamic_focus else None)


MOTION = {"animation": ("animation-name", "animation-duration", "animation-iteration-count"),
          "transition": ("transition-property", "transition-duration")}
TIME = re.compile(rf"({WORD})(ms|s)", re.I)
MOTION_KEYWORDS = set("ease linear ease-in ease-out ease-in-out step-start step-end".split())
ANIMATION_KEYWORDS = set("normal reverse alternate alternate-reverse running paused forwards backwards both".split())


def milliseconds(raw):
    match = TIME.fullmatch(raw)
    number = finite_number(match[1]) if match else None
    if number is not None:
        result = number * (1000 if match[2].lower() == "s" else 1)
        return result if isfinite(result) else None
    return 0 if raw == "0" else None


def iterations(raw):
    if raw == "infinite":
        return float("inf")
    return finite_number(raw) if re.fullmatch(WORD, raw, re.I) else None


def motion_shorthand(value, family):
    if value in {"initial", "unset"}:
        value = "none"
    if value in {"inherit", "revert", "revert-layer"}:
        return None
    name = None
    times = []
    count = 1
    for part in split_css(value):
        keyword = part.lower()
        time = milliseconds(keyword) if TIME.fullmatch(keyword) else None
        if time is not None:
            times.append(time)
        elif keyword in MOTION_KEYWORDS or re.match(r"(?:cubic-bezier|steps|linear)\(", keyword):
            continue
        elif family == "animation" and keyword in ANIMATION_KEYWORDS:
            continue
        elif family == "animation" and iterations(keyword) is not None:
            count = iterations(keyword)
        elif family == "transition" and keyword in {"normal", "allow-discrete"}:
            continue
        elif name is None and (re.fullmatch(r"[a-zA-Z_-][\w-]*", part) or re.fullmatch(QUOTED, part)):
            name = part
        else:
            return None
    if len(times) > 2 or (times and times[0] < 0):
        return None
    return name or ("none" if family == "animation" else "all"), times[0] if times else 0, count


def motion_values(cascade, family, palette):
    result = []
    for index, name in enumerate(MOTION[family]):
        if name not in cascade:
            result.append(())
            continue
        item, _ = cascade[name]
        value = resolve_value(item.value, palette)
        if value is None:
            result.append(None)
            continue
        parts = split_css(value, commas=True)
        if item.name == family:
            effects = [motion_shorthand(part, family) if part else None for part in parts]
            values = [effect[index] if effect is not None else None for effect in effects]
        elif index == 0:
            values = [{"initial": "none" if family == "animation" else "all",
                       "unset": "none" if family == "animation" else "all"}.get(part, part)
                      if re.fullmatch(r"[\w-]+|" + QUOTED, part) and part not in {"inherit", "revert", "revert-layer"}
                      else None for part in parts]
        else:
            parse = milliseconds if index == 1 else iterations
            default = 0 if index == 1 else 1
            values = [default if part.lower() in {"initial", "unset"} else parse(part.lower()) for part in parts]
        result.append(tuple(values) if all(part is not None for part in values) else None)
    return tuple(result)


def motion_effects(values):
    names, durations, *counts = values
    repeats = counts[0] if counts else (1,)
    if names and all(name.lower() == "none" for name in names) or durations and not any(durations) or repeats and not any(repeats):
        return ()
    if names is None or durations is None or repeats is None:
        return None
    names, repeats = names or ("",), repeats or (1,)
    if not durations or not all(duration >= 0 for duration in durations) or not all(count >= 0 for count in repeats):
        return None
    return tuple((name, durations[i % len(durations)], repeats[i % len(repeats)])
                 for i, name in enumerate(names) if name.lower() != "none")


def media_motion_context(context, preference):
    remaining = []
    matched = False
    for scope in context:
        if scope.lower().startswith("@media"):
            query = scope[6:].strip().lower()
            terms = re.split(r"\s+and\s+", query)
            if "," not in query and not query.startswith("not ") and " or " not in query:
                original = terms
                terms = [term for term in terms if not (match := re.fullmatch(
                    r"\(\s*prefers-reduced-motion\s*(?::\s*(reduce|no-preference)\s*)?\)", term))
                    or (match[1] or "reduce") != preference]
                matched |= len(terms) != len(original)
            if terms:
                remaining.append("@media " + " and ".join(terms))
        else:
            remaining.append(scope)
    return tuple(remaining) if matched else None


def inspect_motion(rule, rule_order, selectors, cascade, palette, reduced, has_reduce_query, report):
    if any(media_motion_context(rule.context, mode) is not None for mode in ("reduce", "no-preference")):
        return
    for family, properties in MOTION.items():
        props = {key: cascade[key] for key in properties if key in cascade}
        if not props:
            continue
        original = motion_effects(motion_values(props, family, palette))
        if original == ():
            continue
        item = next(iter(props.values()))[0]
        uncovered = []
        has_override = False
        for selector in selectors:
            overrides = props.copy()
            uncertain = False
            candidates = [*reduced.get(selector, ()), *reduced.get("*", ())] if selector != "*" else reduced.get("*", ())
            for order, candidate_selector, candidate, context, declarations, candidate_palette in sorted(candidates):
                replacements = {key: declarations[key] for key in properties if key in declarations}
                if not replacements:
                    continue
                has_override = True
                if candidate.file != rule.file or context is None or (context and context != rule.context):
                    uncertain = True
                    continue
                for key, (entry, important) in replacements.items():
                    old_entry, old_important = props.get(key, (None, False))
                    if candidate_selector == "*" and selector != "*" and old_entry and (not important or old_important):
                        continue
                    if (important or not old_important) and (important != old_important or not old_entry or order > rule_order):
                        current = overrides.get(key)
                        if important or not current or not current[1]:
                            value = resolve_value(entry.value, candidate_palette) or "unresolved()"
                            overrides[key] = (Declaration(entry.name, value, entry.line), important)
            limited = motion_effects(motion_values(overrides, family, palette))
            if not uncertain and limited == ():
                continue
            if uncertain or limited is None or original is None or tuple(entry[0] for entry in limited) != tuple(entry[0] for entry in original):
                report.skip("MOTION", f"Verify the effective {family} for {selector} with reduced motion enabled.", rule.file, item.line)
                continue
            pairs = list(zip(original, limited))
            if limited != original and all(after[1] <= before[1] and after[2] <= before[2] for before, after in pairs) and all(
                isfinite(after[2]) or after[1] == before[1] for before, after in pairs
            ):
                continue
            uncovered.append(selector)
        if uncovered:
            if has_override:
                missing = "reduced-motion style does not lessen this effect"
            else:
                missing = "no matching reduced-motion style found" if has_reduce_query else "no reduced-motion media rule found"
            report.add("MOTION", "medium", rule.file, item.line, f"{item.name}: {item.value}; {missing}",
                       f"Enable reduced motion and trigger {', '.join(uncovered)}.", "Honor prefers-reduced-motion and remove non-essential motion.")


VIEWPORTS = (320, 768, 1280)
MEDIA_WIDTH = re.compile(r"\(\s*(?:(min|max)-)?width\s*:\s*([^()]+)\)")
MEDIA_OPERAND = rf"(?:width|{WORD}px|0)"
MEDIA_RANGE = re.compile(rf"\(\s*({MEDIA_OPERAND})\s*(<=|>=|<|>|=)\s*({MEDIA_OPERAND})"
                         rf"(?:\s*(<=|>=|<|>|=)\s*({MEDIA_OPERAND}))?\s*\)")


def all_conditions(values):
    values = list(values)
    return False if False in values else None if None in values else True


def any_condition(values):
    values = list(values)
    return True if True in values else None if None in values else False


def media_feature(term, viewport):
    if term in {"screen", "all", "only screen", "only all"}:
        return True
    if term in {"print", "speech", "only print", "only speech"}:
        return False
    width = MEDIA_WIDTH.fullmatch(term)
    if width:
        limit = dimension(width[2], "px")
        if limit is None:
            return None
        return {"min": viewport >= limit, "max": viewport <= limit, None: viewport == limit}[width[1]]
    limits = MEDIA_RANGE.fullmatch(term)
    if limits and "width" in (limits[1], limits[3], limits[5]):
        def compare(left, operator, right):
            a, b = [viewport if word == "width" else dimension(word, "px") for word in (left, right)]
            if a is None or b is None:
                return None
            return {"<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b, "=": a == b}[operator]

        results = [compare(limits[1], limits[2], limits[3])]
        if limits[5]:
            results.append(compare(limits[3], limits[4], limits[5]))
        return all_conditions(results)
    return None


def media_at_width(context, viewport):
    def query_active(branch):
        negative = branch.startswith("not ")
        query = branch.removeprefix("not ")
        groups = re.split(r"\s+or\s+(?![^()]*\))", query)
        result = any_condition(all_conditions(media_feature(term, viewport) for term in re.split(
            r"\s+and\s+(?![^()]*\))", group)) for group in groups)
        return not result if negative and result is not None else result

    return all_conditions(any_condition(query_active(branch) for branch in split_css(scope[6:].lower(), commas=True))
                          for scope in context if re.match(r"@media\b", scope, re.I))


def simple_selector(node, selector):
    match = re.fullmatch(r"(\*|[a-zA-Z][\w-]*)?((?:[.#][\w-]+)*)", selector)
    if not match or not selector:
        return False
    if match[1] not in {None, "*", node.tag}:
        return False
    return all(name in classes(node) if kind == "." else name == attr(node, "id")
               for kind, name in re.findall(r"([.#])([\w-]+)", match[2]))


def matches_element(selector, node):
    parts = list(split_selector_at(selector, SELECTOR_COMBINATOR, keep_combinators=True))
    if not parts or not simple_selector(node, parts.pop()):
        return False
    while parts:
        direct = parts[-1] == ">"
        if direct:
            parts.pop()
        if not parts:
            return False
        test = parts.pop()
        node = node.parent
        while node and not direct and not simple_selector(node, test):
            node = node.parent
        if not node or not simple_selector(node, test):
            return False
    return True


def clipping_declarations(rule, props, palette):
    shorthand = {"overflow": ("overflow-x",), "overflow-inline": ("overflow-x",)}
    cascade = declaration_cascade(rule.declarations, shorthand)
    if "overflow-x" not in cascade:
        return None
    item, _ = cascade["overflow-x"]
    x_mode = (resolve_value(item.value, palette) or "").lower().split()
    item = props.get("position")
    position = (resolve_value(item.value, palette) or "").lower() if item else ""
    return (x_mode[0] if x_mode else "", position)


def clipped_decoration(selector, props, position, viewport, local, nodes, clipping):
    pseudo = PSEUDO_DECORATION.search(selector)
    host = selector[:pseudo.start()] if pseudo else selector
    if position == "fixed":
        return False

    def clips(container, node=None):
        modes, has_clipping_box = [], False
        for owner, context, (mode, box_position) in clipping:
            if owner == container or (node is not None and matches_element(owner, node)):
                active = media_at_width(context, viewport)
                if active is not False:
                    modes.append(mode)
                    has_clipping_box |= active is True and (position != "absolute" or box_position in {"relative", "absolute", "sticky", "fixed"})
        return has_clipping_box and all(mode in {"hidden", "clip"} for mode in modes)

    if pseudo:
        content = props.get("content")
        generated = resolve_value(content.value, local) if content else None
        if generated in {'""', "''", "none", "normal"} and clips(host):
            return True
    if nodes:
        for node in nodes:
            chain = []
            ancestor = node
            while ancestor:
                chain.append(ancestor)
                ancestor = ancestor.parent
            decorative = any(hidden_element(ancestor) for ancestor in chain)
            if pseudo:
                decorative |= generated in {'""', "''", "none", "normal"}
            if not decorative or not any(clips(None, ancestor) for ancestor in (chain if pseudo else chain[1:])):
                return False
        return True
    return False


def inspect_overflow(rule, selectors, props, local, elements, clipping, hidden_rules, report, scope):
    def value(name):
        return resolve_value(props[name].value, local) if name in props else None

    width_name = "width" if "width" in props else "inline-size"
    width = pixels(value(width_name))
    candidates = []
    if width_name in props and selectors:
        caps = {name: value(name) for name in ("max-width", "max-inline-size") if name in props}
        cap = min((pixels(raw) for raw in caps.values() if pixels(raw) is not None), default=float("inf"))
        floors = [pixels(value(name)) for name in ("min-width", "min-inline-size") if name in props and value(name) != "auto"]
        if (width is None or width < 0 or value("writing-mode") not in {None, "horizontal-tb"}
                or "writing-mode" in props and value("writing-mode") is None
                or {"width", "inline-size"} <= props.keys() or None in floors
                or any(pixels(raw) is None and raw != "none" for raw in caps.values())):
            report.skip("OVERFLOW", f"Resolve the width and its constraints in a browser{scope}.", rule.file, props[width_name].line)
        else:
            width = max(min(width, cap), max(floors, default=0))
            viewports = [v for v in VIEWPORTS if width > v]
            if viewports and set(props) & {"overflow", "overflow-x", "overflow-inline"}:
                report.skip("OVERFLOW", f"Verify the width and clipping of the rendered box{scope}.", rule.file, props[width_name].line)
            else:
                candidates.append((width_name, viewports))
    elif selectors:
        for name in ("min-width", "min-inline-size"):
            if name in props and (pixels(value(name)) is None or pixels(value(name)) > VIEWPORTS[0]) and value(name) != "auto":
                report.skip("OVERFLOW", f"Verify the minimum width in its rendered containing box{scope}.", rule.file, props[name].line)
    whitespace = value("white-space")
    position = value("position")
    if "white-space" in props and whitespace not in {"normal", "wrap", "pre-wrap", "pre-line", "break-spaces", "nowrap", "pre"}:
        report.skip("OVERFLOW", f"Resolve the wrapping behavior in a browser{scope}.", rule.file, props["white-space"].line)
    if whitespace in {"nowrap", "pre"} and value("text-overflow") != "ellipsis":
        candidates.append(("white-space", list(VIEWPORTS)))
    has_template = any(node.templated or "..." in node.attrs or any(dynamic_attribute(node, name) for name in
                       ("class", "classname", "id")) for node in elements)
    for name, viewports in candidates:
        for selector in selectors:
            host = PSEUDO_DECORATION.split(selector, maxsplit=1)[0]
            nodes = ([rule.element] if rule.element else [node for node in elements if matches_element(host, node)]) if viewports else []
            dynamic_owner = False
            hidden = False
            hidden_contexts = set()
            for node in nodes:
                while node:
                    dynamic_owner |= "..." in node.attrs or any(dynamic_attribute(node, attr_name) for attr_name in
                                                               ("class", "classname", "id", "style", "hidden", "aria-hidden"))
                    hidden |= ("hidden" in node.attrs and not dynamic_attribute(node, "hidden")) or inline_hidden(node, rendered=True)
                    hidden_contexts.update(context for owner, context in hidden_rules if matches_element(owner, node))
                    node = node.parent
            # Report the first tested viewport where this candidate is active and uncontained.
            unknown = False
            missing_owner = not nodes and (position in {"absolute", "fixed"} or bool(elements and re.search(r"[\s>+~:]", host)))
            for viewport in viewports:
                active = media_at_width(rule.context, viewport)
                if active is False:
                    continue
                if (active is None or missing_owner or dynamic_owner or (not nodes and has_template) or hidden
                        or any(media_at_width(context, viewport) is not False for context in hidden_contexts)):
                    unknown = True
                    continue
                if clipped_decoration(selector, props, position, viewport, local, nodes, clipping):
                    continue
                if name == "white-space":
                    measured = f"white-space: {whitespace}; no ellipsis"
                    fix = "Allow wrapping or provide a deliberate truncation treatment."
                else:
                    measured = f"Fixed width {width:g}px; viewport {viewport}px"
                    fix = "Use a responsive width or constrain it with max-width."
                report.add("OVERFLOW", "low" if name == "white-space" else "medium", rule.file, props[name].line,
                           measured, f"Open a {viewport}px viewport and render {selector}{scope} with representative text.", fix)
                break
            else:
                if unknown:
                    evidence = ("the rendered template owner, visibility and clipping" if dynamic_owner or (has_template and not nodes)
                                else "the owner and ancestor visibility" if hidden or hidden_contexts
                                else "its containing box, visibility and clipping" if missing_owner else "the active media conditions")
                    report.skip("OVERFLOW", f"Verify {evidence} for {selector} at applicable widths{scope}.",
                                rule.file, props[name].line)


WRAPPING_LONGHANDS = {"white-space-collapse", "text-wrap-mode", "white-space-trim"}
CHECK_PROPERTIES = {
    "CONTRAST": re.compile(r"color$|background(?:-|$)|font(?:-(?:size|weight)$|$)|(?:opacity|mix-blend-mode|filter|backdrop-filter)$"),
    "FOCUS": re.compile(r"outline(?:-|$)|box-shadow$"),
    "TOUCH": re.compile(r"(?:min-|max-)?(?:width|height|inline-size|block-size)$|padding(?:-|$)|border(?:-|$)|(?:box-sizing|writing-mode|direction)$"),
    "FONT": re.compile(r"font(?:-size)?$"),
    "OVERFLOW": re.compile(r"(?:min-|max-)?(?:width|inline-size)$|overflow(?:-|$)|(?:white-space|text-overflow|position|writing-mode|direction)$|"
                           + "|".join(sorted(WRAPPING_LONGHANDS))),
    "MOTION": re.compile(r"(?:animation|transition)(?:-|$)"),
    "DARK": re.compile(r"(?:color|color-scheme|background(?:-color)?|border-color|outline-color|fill|stroke)$"),
}
VISIBILITY = {"display", "visibility", "content-visibility", "opacity"}
PLAIN_DARK = re.compile(r"@media\s*\(\s*prefers-color-scheme\s*:\s*dark\s*\)", re.I)
SELECTOR_UNCERTAINTY = "A functional selector may change which elements receive these styles. Verify the selector match and computed styles."


def rule_items(rule):
    props = rule.props
    result = {code: [item for name, item in props.items() if pattern.fullmatch(name)]
              for code, pattern in CHECK_PROPERTIES.items()}
    if "all" in props or "@dependency" in props:
        item = props.get("all") or props["@dependency"]
        for items in result.values():
            items.append(item)
    return result


def adjacent_rules(rules):
    merged = []
    for rule in rules:
        if merged:
            previous = merged[-1]
            if (rule.selector and not previous.tag and not rule.tag and not previous.uncertainty and not rule.uncertainty
                    and (previous.file, previous.selector, previous.context, previous.component) ==
                        (rule.file, rule.selector, rule.context, rule.component)):
                merged[-1] = replace(previous, declarations=previous.declarations + rule.declarations)
                continue
        merged.append(rule)
    return merged


def unsupported_context(rule, code):
    for scope in rule.context:
        if not re.match(r"@media\b", scope, re.I):
            return f"The cascade inside {scope.split()[0]} requires computed styles."
    if not rule.context or all(PLAIN_DARK.fullmatch(scope) for scope in rule.context):
        return ""
    if code == "OVERFLOW" or (code == "MOTION" and any(REDUCED_MEDIA.search(scope) for scope in rule.context)):
        return ""
    return "The media conditions require computed styles."


def selector_owner(selector):
    if "\\" in selector:
        return "", frozenset()
    surface = selector_surface(selector_tail(selector))
    host = re.sub(r":{1,2}[\w-]+", "", surface)
    tag = re.match(r"[a-zA-Z][\w-]*", host)
    owner = "html" if re.search(r"(?<!:):root(?![\w-])", surface, re.I) else tag[0] if tag else ""
    return owner, frozenset(re.findall(r"[.#][\w-]+", host))


def cascade_gaps(rules, elements, items, selectors, functional):
    # Index the rightmost selector requirements. Shared owners and classes
    # observed together in markup can change a declaration's winning value.
    slots = defaultdict(set)
    owners = defaultdict(set)
    components = defaultdict(list)
    functional_orders = {order for order, parts in enumerate(selectors) if functional.intersection(parts)}
    selector_names = {selector: selector_owner(selector) for parts in selectors for selector in parts}
    decorations = {selector for selector in selector_names if PSEUDO_DECORATION.search(selector_surface(selector))}
    props = [rule.props for rule in rules]
    inline_orders = {order for order, rule in enumerate(rules) if rule.element}
    for node in elements:
        components[node.file].append(node)
        keys = {node.tag, *("." + name for name in classes(node))}
        if attr(node, "id") and not dynamic_attribute(node, "id"):
            keys.add("#" + attr(node, "id"))
        for key in keys:
            owners[key].update(keys)
    for order, parts in enumerate(selectors):
        if rules[order].element:
            node = rules[order].element
            for key in {node.tag, *("." + name for name in classes(node)), "#" + attr(node, "id")}:
                slots[key].add(order)
            continue
        for selector in parts:
            tag, keys = selector_names[selector]
            for key in {*keys, tag} - {""} or {"*"}:
                slots[key].add(order)

    for order, rule in enumerate(rules):
        remaining = {code for code, entries in items[order].items() if entries and code != "DARK"}
        if not remaining:
            continue
        competitors = slots["*"] | functional_orders
        if rule.element:
            for key in {rule.element.tag, *("." + name for name in classes(rule.element)), "#" + attr(rule.element, "id")}:
                competitors.update(slots[key])
        for selector in selectors[order]:
            tag, keys = selector_names[selector]
            if not tag and not keys:
                competitors.update(inline_orders)
            for key in {*keys, tag} - {""}:
                for related in owners.get(key, set()) | {key}:
                    competitors.update(slots[related])
        for other_order in competitors - {order}:
            other = rules[other_order]
            if any(scope.lower().startswith(("@keyframes", "@-webkit-keyframes")) for scope in other.context):
                continue
            if rule.component and other.component and rule.file != other.file:
                continue
            if rule.element or other.element:
                if rule.element and other.element:
                    continue
                node, stylesheet = (rule.element, other_order) if rule.element else (other.element, order)
                if rules[stylesheet].component and rules[stylesheet].file != node.file:
                    continue
                if not any(selector_may_apply(selector, node) for selector in selectors[stylesheet]):
                    continue
            elif not any(selectors_overlap(a, b, owners, selector_names, decorations, functional)
                         for a in selectors[order] for b in selectors[other_order]):
                continue
            if rule.component != other.component and rule.file != other.file:
                scoped, global_order = (rule, other_order) if rule.component else (other, order)
                simple = all(re.fullmatch(r"[\w\s>.*#-]+", selector) for selector in selectors[global_order])
                if simple and components[scoped.file] and not any(
                        matches_element(selector, node) for selector in selectors[global_order] for node in components[scoped.file]):
                    continue
            for code in sorted(remaining):
                entries = items[order][code]
                changes = items[other_order][code]
                if code in {"FOCUS", "MOTION"} and not (rule.element or other.element or other.uncertainty or other_order in functional_orders or unsupported_context(other, code) or
                                                         other.context == rule.context and set(selectors[order]) & set(selectors[other_order])):
                    continue
                if code == "TOUCH" and not touch_axes(entries) & touch_axes(changes):
                    changes = []
                if code == "OVERFLOW":
                    candidates = [item for item in entries if item.name in {"width", "inline-size", "white-space"}]
                    if not any(item.name == "white-space" or pixels(item.value) is None or any(
                            pixels(item.value) > viewport and media_at_width(rule.context, viewport) is not False
                            for viewport in VIEWPORTS) for item in candidates):
                        continue
                if changes or VISIBILITY.intersection(props[other_order]):
                    remaining.remove(code)
                    reason = (SELECTOR_UNCERTAINTY if other_order in functional_orders else
                              "Overlapping rules may change the winning declarations or visibility. Verify computed styles.")
                    yield order, code, reason
            if not remaining:
                break


def selector_may_apply(selector, node):
    if PSEUDO_DECORATION.search(selector_surface(selector)):
        return False
    if re.fullmatch(r"[\w\s>.*#-]+", selector):
        return matches_element(selector, node)
    tag, keys = selector_owner(selector)
    return (not tag or tag == node.tag) and keys <= {*("." + name for name in classes(node)), "#" + attr(node, "id")}


def selectors_overlap(left, right, owners, selector_names, decorations, functional):
    if (left in decorations) != (right in decorations):
        return False
    left_tag, left_keys = selector_names[left]
    right_tag, right_keys = selector_names[right]
    if left_tag and right_tag and left_tag != right_tag:
        return False
    ids = {key for key in left_keys | right_keys if key.startswith("#")}
    if len(ids) > 1:
        return False
    if left in functional or right in functional or not left_keys or not right_keys or left_keys & right_keys:
        return True
    return any(right_keys & owners.get(key, set()) for key in left_keys)


BOX_AXES = (("width", "inline-size", ("left", "right"), "inline"),
            ("height", "block-size", ("top", "bottom"), "block"))
BOX_SIDES = ("top", "right", "bottom", "left")


def touch_axes(items):
    result = set()
    for axis, logical, sides, flow in BOX_AXES:
        if any(not item.name.startswith(("width", "height", "inline-size", "block-size", "min-", "max-", "padding-", "border-"))
               or any(part in item.name.split("-") for part in (axis, flow, *sides))
               or item.name in {"border-width", "border-style"} for item in items):
            result.add(axis)
    return result


def box_sides(parts):
    if not 1 <= len(parts) <= 4:
        return [None] * 4
    top = parts[0]
    right = parts[1] if len(parts) >= 2 else top
    return [top, right, parts[2] if len(parts) >= 3 else top, parts[3] if len(parts) == 4 else right]


def touch_extent(rule, axis, logical, sides, flow, palette):
    other_side = {"left": "start", "right": "end", "top": "start", "bottom": "end"}
    dimensions = {(prefix + logical): (prefix + axis,) for prefix in ("", "min-", "max-")}
    padding = {"padding": tuple("padding-" + side for side in BOX_SIDES),
               f"padding-{flow}": tuple("padding-" + side for side in sides),
               **{f"padding-{flow}-{other_side[side]}": ("padding-" + side,) for side in sides}}
    borders = {f"border-{kind}": tuple(f"border-{side}-{kind}" for side in BOX_SIDES) for kind in ("style", "width")}
    cascade = declaration_cascade(rule.declarations, {**dimensions, **padding, **borders})
    if axis not in cascade:
        return None, None
    item = cascade[axis][0]

    def value(name):
        return resolve_value(cascade[name][0].value, palette) if name in cascade else None

    def length(name, default, keywords):
        if name not in cascade or value(name) in keywords:
            return default
        number = pixels(value(name))
        return number if number is not None and number >= 0 else None

    size = length(axis, 0, ())
    minimum = length("min-" + axis, 0, ("auto",))
    maximum = length("max-" + axis, float("inf"), ("none",))
    if (None in (size, minimum, maximum) or value("writing-mode") not in {None, "horizontal-tb"}
            or ("writing-mode" in cascade and value("writing-mode") is None)
            or ("box-sizing" in cascade and value("box-sizing") not in {"border-box", "content-box"})):
        return item, None
    outer = max(minimum, min(size, maximum))
    edges = 0
    if any(entry.name.startswith("border-" + flow) or entry.name in {"border", *("border-" + side for side in sides)}
           for entry in rule.declarations):
        return item, None

    # Mixing physical and directional padding needs the effective direction.
    names = {entry.name for entry in rule.declarations}
    logical_padding = rule.props.get(f"padding-{flow}")
    if flow == "inline" and names & {"padding", *("padding-" + side for side in sides)} and (
            names & {f"padding-{flow}-start", f"padding-{flow}-end"} or
            logical_padding and len(split_css(resolve_value(logical_padding.value, palette) or "")) != 1):
        return item, None
    for index, side in enumerate(sides):
        key = "padding-" + side
        if key in cascade:
            entry = cascade[key][0]
            parts = split_css(value(key) or "")
            if entry.name == "padding":
                raw = box_sides(parts)[BOX_SIDES.index(side)]
            elif entry.name == f"padding-{flow}" and 1 <= len(parts) <= 2:
                raw = parts[min(index, len(parts) - 1)]
            else:
                raw = parts[0] if len(parts) == 1 else None
            width = pixels(raw)
            if width is None or width < 0:
                return item, None
            edges += width
        style_key = f"border-{side}-style"
        style = value(style_key)
        if style_key in cascade and cascade[style_key][0].name == "border-style":
            style = box_sides(split_css(style or ""))[BOX_SIDES.index(side)]
        if style in {"none", "hidden"}:
            continue
        border_key = f"border-{side}-width"
        if border_key in cascade:
            raw = value(border_key)
            if cascade[border_key][0].name == "border-width":
                raw = box_sides(split_css(raw or ""))[BOX_SIDES.index(side)]
            width = pixels(raw)
            if width is None or width < 0 or (width and not style):
                return item, None
            edges += width
        elif style_key in cascade:
            return item, None
    outer = max(outer, edges) if value("box-sizing") == "border-box" else outer + edges
    return item, outer if isfinite(outer) else None


def inspect_web(rules, elements, report, *, dynamic_focus=False, script_theme=None):
    rules = adjacent_rules(rules)
    items = [rule_items(rule) for rule in rules]
    selectors_by_rule = [split_selectors(rule.selector) for rule in rules]
    functional = {selector for selectors in selectors_by_rule for selector in selectors
                  if "(" in selector and FUNCTIONAL_SELECTOR.search(css_unescape(selector_surface(selector)))}
    registered = token_dependents(rules, registered_properties(rules))
    functional_tokens = token_dependents(rules, {
        item.name for rule, selectors in zip(rules, selectors_by_rule) if functional.intersection(selectors)
        for item in rule.declarations if item.name.startswith("--")
    })
    unknown_values = dict.fromkeys(registered | functional_tokens)
    gaps = defaultdict(dict)
    for order, code, reason in cascade_gaps(rules, elements, items, selectors_by_rule, functional):
        gaps[order][code] = reason
    unresolved_tokens = False
    for order, rule in enumerate(rules):
        if any(scope.lower().startswith(("@keyframes", "@-webkit-keyframes")) for scope in rule.context):
            continue
        context = unsupported_context(rule, "CONTRAST")
        unresolved_tokens |= bool((rule.uncertainty or context) and any(item.name.startswith(("--", "$")) for item in rule.declarations))
        for code, entries in items[order].items():
            if entries:
                reason = rule.uncertainty or unsupported_context(rule, code)
                if not reason and functional.intersection(selectors_by_rule[order]):
                    reason = SELECTOR_UNCERTAINTY
                if code == "OVERFLOW" and any(item.name in WRAPPING_LONGHANDS for item in entries):
                    reason = "White-space longhands affect wrapping. Verify the computed white-space and overflow."
                if unknown_values:
                    references = set().union(*(token_references(item.value) for item in entries))
                    if registered & references:
                        reason = "An @property registration can change this value. Verify the registered property and computed styles."
                    elif functional_tokens & references:
                        reason = "A functional selector can change a referenced token. Verify the selector match and computed styles."
                if not reason and "all" in rule.props:
                    reason = "The all shorthand may reset the checked declarations."
                if reason:
                    gaps[order][code] = reason
    for order, rule in enumerate(rules):
        for code, entries in items[order].items():
            if unresolved_tokens and any(re.search(r"\bvar\(|\$", item.value, re.I) for item in entries):
                gaps[order].setdefault(code, "A conditional or generated token may change this value. Verify computed styles.")
            if code in gaps[order]:
                for line in sorted({item.line for item in entries}):
                    report.skip(code, gaps[order][code], rule.file, line)
    tokens, dark_tokens = global_tokens(rules)
    dark_values = {name: literal for (_, name), literal in dark_tokens.items()}
    findings_for_tokens = defaultdict(list)
    spacing = defaultdict(set)
    raw_spaces = []
    controls = [classes(node) for node in elements if node.tag in {"a", "button"} or attr(node, "role") == "button"]
    focus = defaultdict(list)
    focus_rules = defaultdict(list)
    dark = False
    reduced = defaultdict(list)
    clipping = []
    hidden_rules = []
    prepared = []
    has_reduce_query = False
    first_color = first_color_token = None
    for order, rule in enumerate(rules):
        props = rule.props
        selectors = selectors_by_rule[order]
        dark = dark or (not rule.uncertainty and not functional.intersection(selectors) and dark_rule(rule) and
                        any(name.startswith("--") or name in COLOR_PROPERTIES for name in props))
        local_tokens = {name: item.value for name, item in props.items() if name.startswith(("--", "$"))}
        base = {name: literal for (file, name), literal in tokens.items() if not file or file == rule.file}
        dark_palette = ChainMap(unknown_values, local_tokens, dark_values, base)
        local = dark_palette if dark_rule(rule) else ChainMap(unknown_values, local_tokens, base)
        for item in props.values():
            if item.name in COLOR_PROPERTIES or item.name.startswith(("--", "$")):
                if re.search(r"\blight-dark\(", resolve_value(item.value, local) or item.value, re.I):
                    dark = True
                    report.skip("DARK", "Verify light-dark() against the effective color-scheme in the rendered element.", rule.file, item.line)
        background = declaration_cascade(rule.declarations, BACKGROUND)
        outline = outline_parts(rule, local)
        motion = declaration_cascade(rule.declarations, MOTION)
        prepared.append((rule, props, selectors, local, dark_palette, background, outline, motion))
        if "MOTION" not in gaps[order] and any(REDUCED_MEDIA.search(scope) for scope in rule.context):
            has_reduce_query = True
            context = media_motion_context(rule.context, "reduce")
            for selector in selectors:
                reduced[selector].append((order, selector, rule, context, motion, local))
        mode = clipping_declarations(rule, props, local)
        for selector in selectors:
            if "FOCUS" not in gaps[order] and FOCUS_STATE.search(selector):
                focus_rules[(rule.file, selector, rule.context)].append((rule, local))
            if mode and not rule.uncertainty and not unsupported_context(rule, "OVERFLOW") and not PSEUDO_DECORATION.search(selector):
                clipping.append((selector, rule.context, mode))
            if visually_absent(props, local):
                hidden_rules.append((selector, rule.context))

    for (file, selector, context), blocks in focus_rules.items():
        owner = focus_owner(selector)
        combined = Rule(file, selector, context)
        for rule, palette in blocks:
            for item in rule.declarations:
                if item.name in OUTLINE or item.name in OUTLINE["outline"] or ALTERNATIVE_FOCUS.match(item.name):
                    raw, important = declaration_priority(item.value)
                    value = resolve_value(raw, palette) or "var(--unresolved)"
                    combined.declarations.append(Declaration(item.name, value + (" !important" if important else ""), item.line))
        parts = outline_parts(combined, {})
        indicator, removed = outline_indicator(parts)
        complete = indicator and bool(re.fullmatch(re.escape(owner) + r":focus(?:-visible)?", selector, re.I))
        alternate = any(ALTERNATIVE_FOCUS.match(name) and item.value.lower() not in {"none", "transparent", "unset", "initial"}
                        for name, item in combined.props.items())
        if indicator or alternate or (parts and removed is None):
            priorities = declaration_cascade(combined.declarations, OUTLINE)
            strong = all(priorities.get(name, (None, False))[1] for name in OUTLINE["outline"])
            focus[owner].append((complete, strong, context, alternate))

    for order, (rule, props, selectors, local, dark_palette, background, outline, motion) in enumerate(prepared):
        # Root-level SCSS declarations are still collected as scale tokens.
        active = bool(selectors) and not any(scope.startswith(("@keyframes", "@-webkit-keyframes")) for scope in rule.context)

        def value(name, palette=local):
            return resolve_value(props[name].value, palette) if name in props else None

        def number(name):
            return pixels(value(name))

        scope = f" inside {' / '.join(rule.context)}" if rule.context else ""
        applies = f"when {rule.selector} applies{scope}"
        for item in rule.declarations:
            raw, _ = declaration_priority(item.value)
            if rule.uncertainty or unsupported_context(rule, "DARK"):
                continue
            if item.name.startswith(("--", "$")):
                if first_color_token is None and color(resolve_value(raw, local) or "") is not None:
                    first_color_token = (rule, item)
                if re.search(r"(?:space|spacing|gap|padding|margin|inset)(?:-|\d|$)", item.name, re.I):
                    size = dimension(resolve_value(raw, local), "px")
                    if size is not None:
                        spacing[rule.file if item.name.startswith("$") else ""].add(size)
                continue
            if not active:
                continue
            literal = color(raw) if item.name in COLOR_PROPERTIES else None
            if literal is not None and literal[3] > 0:
                findings_for_tokens[("color", literal)].append((rule, item, raw))
            if SPACE_PROPERTY.fullmatch(item.name):
                for part in raw.split():
                    size = dimension(part, "px")
                    if size is not None and size != 0:
                        findings_for_tokens[("space", size)].append((rule, item, part))
                        raw_spaces.append((rule, item, size))
        if not active:
            continue

        fg = props.get("color")
        bg = background.get("background-color")
        if first_color is None and "DARK" not in gaps[order] and not rule.uncertainty:
            explicit = next((item for item in props.values() if item.name in COLOR_PROPERTIES
                             and color(value(item.name) or "") is not None), None)
            if explicit:
                first_color = (rule, explicit)
        fill, image_state = background_values(background, local)
        if "CONTRAST" in gaps[order]:
            pass
        elif fg and visually_absent(props, local):
            report.skip("CONTRAST", f"Verify the color pair when the element is visible {applies}.", rule.file, fg.line)
        elif fg and any(re.search(r"\blight-dark\(", resolve_value(item.value, local) or "", re.I)
                        for item in (fg, bg[0] if bg else fg)):
            report.skip("CONTRAST", f"Resolve light-dark() with the effective color-scheme {applies}.", rule.file, fg.line)
        elif "font" in props and (fg or bg):
            report.skip("CONTRAST", f"The font shorthand can reset the text size and weight {applies}. Verify the contrast threshold.",
                        rule.file, (fg or bg[0]).line)
        elif image_state == "image":
            report.skip("CONTRAST", f"Text may be over an image or gradient {applies}. Measure the rendered backdrop.",
                        rule.file, (fg or background["background-image"][0]).line)
        elif fg and image_state == "unknown":
            report.skip("CONTRAST", f"The background image or layer could not be resolved {applies}.", rule.file, fg.line)
        elif fg and bg:
            if not set(props).intersection({"opacity", "mix-blend-mode", "background-blend-mode", "filter", "backdrop-filter"}):
                raw_size = value("font-size")
                length = raw_size or ""
                size = pixels(length)
                if size is None:
                    points = dimension(raw_size, "pt")
                    size = points * (4 / 3) if points is not None else None
                weight = value("font-weight") or ""
                parsed_weight = css_number(weight)
                invalid_weight = "font-weight" in props and weight.lower() not in {"normal", "bold", "bolder", "lighter", "initial", "unset"} and (
                    parsed_weight is None or parsed_weight[1] or not 1 <= parsed_weight[0] <= 1000)
                invalid_size = "font-size" in props and (size is None or size < 0 or not isfinite(size))
                if invalid_weight or invalid_size:
                    report.skip("CONTRAST", f"The declared font size or weight could not be resolved {applies}.", rule.file, fg.line)
                else:
                    bold = weight.lower() in {"bold", "bolder"} or bool(parsed_weight and parsed_weight[0] >= 700)
                    size = size or 0
                    threshold = 3.0 if size >= 24 or (size >= 56 / 3 and bold) else 4.5
                    base_pair = (value("color"), fill)
                    inspect_contrast(report, rule.file, fg.line, *base_pair, threshold, applies)
                    if dark_tokens and not dark_rule(rule):
                        dark_fill, dark_image = background_values(background, dark_palette)
                        dark_pair = (value("color", dark_palette), dark_fill)
                        dark_applies = f"{applies} with the dark tokens"
                        if dark_image in {"image", "unknown"}:
                            report.skip("CONTRAST", f"Measure the rendered backdrop {dark_applies}.", rule.file, fg.line)
                        elif dark_pair != base_pair:
                            inspect_contrast(report, rule.file, fg.line, *dark_pair, threshold, dark_applies)
            else:
                report.skip("CONTRAST", f"Opacity, blending, or filters may alter the rendered contrast {applies}.", rule.file, fg.line)
        elif fg or bg:
            report.skip("CONTRAST", f"A complete color pair could not be resolved {applies}.", rule.file, (fg or bg[0]).line)

        if "FOCUS" not in gaps[order]:
            inspect_focus(rule, selectors, outline, focus, local, elements, report, scope, dynamic_focus)

        targets = [selector for selector in selectors if button_target(rule, [selector], controls)]
        if targets and "TOUCH" not in gaps[order]:
            for axis, logical, sides, flow in BOX_AXES:
                item, outer = touch_extent(rule, axis, logical, sides, flow, local)
                if item is None:
                    continue
                if visually_absent(props, local):
                    report.skip("TOUCH", f"Measure the target when it is visible {applies}.", rule.file, item.line)
                elif outer is None:
                    report.skip("TOUCH", f"The {axis} or box model could not be resolved {applies}.", rule.file, item.line)
                elif outer < 44:
                    report.add("TOUCH", "medium", rule.file, item.line, f"Declared {axis} {outer:g}px (target 44px)",
                               f"Use the control with touch when {', '.join(targets)} applies{scope}.", "Increase the tappable dimension to at least 44px.")

        size = number("font-size")
        if "FONT" in gaps[order]:
            pass
        elif "font" in props or ("font-size" in props and (size is None or size < 0)):
            item = props.get("font") or props["font-size"]
            report.skip("FONT", f"Resolve the computed font size {applies}.", rule.file, item.line)
        elif size is not None and size < 12:
            report.add("FONT", "medium", rule.file, props["font-size"].line, f"font-size: {size:g}px (target 12px)",
                       f"Read the text {applies}.", "Increase the font size and use a relative unit for scalable text.")
        elif size is not None and (rule.tag in {"body", "main", "p", "article"} or any(
            re.match(r"^(?:html|body|main|p|article|:root|\.body-text|\.main-text)(?=$|[.#:\[])", selector_tail(selector), re.I)
            for selector in selectors
        )):
            report.add("FONT", "low", rule.file, props["font-size"].line, f"Primary text font-size: {size:g}px",
                       f"Change the browser's default font size {applies}.", "Use a relative unit such as rem for primary text.")

        visible = [selector for selector in selectors if not visually_hidden(rule, selector, props)]
        if "OVERFLOW" not in gaps[order]:
            if visually_absent(props, local):
                for item in items[order]["OVERFLOW"]:
                    report.skip("OVERFLOW", f"Verify the width when the element is visible {applies}.", rule.file, item.line)
            else:
                inspect_overflow(rule, visible, props, local, elements, clipping, hidden_rules, report, scope)
        if "MOTION" not in gaps[order]:
            inspect_motion(rule, order, selectors, motion, local, reduced, has_reduce_query, report)

    selection = theme_selection(rules, elements) or script_theme
    if selection:
        file, line, evidence = selection
        report.skip("DARK", f"Found {evidence}. Verify the active palette and contrast in the browser.", file, line)
    elif (first_color or first_color_token) and not dark:
        rule, item = first_color or first_color_token
        report.add("DARK", "low", rule.file, item.line, "Explicit colors; no dark media rules or dark token selector found",
                   "Switch to dark mode in the scanned interface.", "Provide a dark palette and verify its text and control contrast.")

    for rule, item, size in raw_spaces:
        scale = spacing.get("", set()) | spacing.get(rule.file, set())
        if len(scale) >= 2 and size not in scale:
            report.add("TOKENS", "low", rule.file, item.line, f"{item.name}: {size:g}px; outside the declared spacing scale",
                       f"Compare {rule.selector} with the shared spacing scale.", "Use the nearest spacing token or document the exception.")
    if any(item.name.startswith(("--", "$")) for rule in rules for item in rule.declarations):
        for (kind, _), entries in findings_for_tokens.items():
            if len(entries) < 5:
                continue
            rule, item, raw = entries[0]
            report.add("TOKENS", "low", rule.file, item.line, f"{kind.capitalize()} {raw} appears {len(entries)} times as a literal",
                       "Compare literal declarations across the scanned styles.",
                       "Reuse an existing token or define one for this repeated value.")


ANDROID = "http://schemas.android.com/apk/res/android "
ANDROID_REF = re.compile(r"@(?:(android):)?color/([\w.]+)")
NIGHT = re.compile(r"(?:^|-)night(?:-|$)")
LIST_OR_REQUEST = re.compile(
    r"\b(?:fetch|useQuery|axios(?:\.(?:get|post))?|useSWR)\s*\(|"
    r"\.\s*map\s*\(|\bv-for\s*=|\{#each\b|<(?:ul|ol|table)\b", re.I
)
STATE_MARKERS = {
    "loading": r"\b(?:is[_-]?loading|loading|pending|spinner|skeleton|progressbar|isFetching|aria-busy)\b",
    "empty": r"\b(?:is[_-]?empty|empty(?:State|View)?|no[_-]?(?:items|results|data)|zero[_-]?state)\b|\blength\s*(?:[!=]==?\s*0|[<>]=?\s*[01])|!\s*[\w.]+\.length\b",
    "error": r"\b(?:is[_-]?error|error(?:State|View|Message)?|failed|failure|catch)\b",
}


def parse_android(source, report):
    parser = expat.ParserCreate(namespace_separator=" ")
    nodes = []
    stack = []

    def start(tag, attrs):
        stack.append((tag, attrs, parser.CurrentLineNumber, []))

    def end(_):
        nodes.append(stack.pop())

    def text(content):
        if stack:
            stack[-1][3].append(content)

    def dtd(*_):
        raise ValueError("DOCTYPE is disallowed")

    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = text
    parser.StartDoctypeDeclHandler = dtd
    parser.ExternalEntityRefHandler = lambda *_: 0
    try:
        parser.Parse(source.text, True)
    except expat.ExpatError as error:
        report.skip("SOURCE", f"Invalid Android XML ({expat.ErrorString(error.code)}).", source.file, error.lineno)
        return []
    except ValueError:
        report.skip("SOURCE", "Android XML with a DOCTYPE was omitted.", source.file, parser.CurrentLineNumber)
        return []
    return sorted(nodes, key=lambda node: node[2])


def android_config(qualifier):
    match = re.fullmatch(r"(?:(land|port)(?:-(night|notnight))?|(night|notnight))?", qualifier)
    return (match[1], match[2] or match[3]) if match else None


def android_qualifier(options, config):
    orientation, theme = config
    # Orientation takes precedence over night mode in Android's resource selection.
    priorities = (f"{orientation}-{theme}", orientation, theme, "")
    return next((qualifier for qualifier in priorities if qualifier in options), None)


def android_color(value, variants, config):
    seen = set()
    for _ in range(128):
        match = ANDROID_REF.fullmatch(value)
        if not match:
            return value
        name = match[2]
        if match[1]:
            return {"black": "#000000", "white": "#ffffff", "transparent": "#00000000"}.get(name)
        options = variants.get(name, {})
        if name in seen or any(android_config(qualifier) is None for qualifier in options):
            return None
        selected = android_qualifier(options, config)
        if selected is None:
            return None
        value = options[selected]
        seen.add(name)
    return None


def inspect_android(sources, report):
    palettes = defaultdict(lambda: defaultdict(dict))
    first_colors = {}
    night = set()
    layouts = []
    layout_options = defaultdict(set)
    for source in sources:
        path = Path(source.file)
        module = path.parent.parent.as_posix()
        folder = path.parent.name
        qualifier = folder.partition("-")[2]
        nodes = parse_android(source, report)
        if folder.startswith("values"):
            for tag, attrs, line, content in nodes:
                if tag == "color" and attrs.get("name"):
                    palettes[module][attrs["name"]][qualifier] = "".join(content).strip()
                    first_colors.setdefault(module, (source.file, line))
                    if NIGHT.search(qualifier):
                        night.add(module)
        else:
            layouts.append((source, nodes, module, qualifier))
            layout_options[(module, path.name)].add(qualifier)
            if nodes and NIGHT.search(qualifier):
                night.add(module)

    for source, nodes, module, qualifier in layouts:
        variants = palettes[module]
        siblings = layout_options[(module, Path(source.file).name)]
        config = android_config(qualifier)
        modes = []
        if config is not None and all(android_config(option) is not None for option in siblings):
            orientation, theme = config
            palette_configs = [android_config(option) for options in variants.values() for option in options]
            orientation_matters = any(item and item[0] for item in palette_configs) or any(android_config(option)[0] for option in siblings)
            night_matters = any(item and item[1] for item in palette_configs) or any(android_config(option)[1] for option in siblings)
            orientations = [orientation] if orientation or not orientation_matters else ["port", "land"]
            themes = [theme] if theme else (["notnight", "night"] if night_matters else ["notnight"])
            modes = [(direction, mode) for direction in orientations for mode in themes
                     if android_qualifier(siblings, (direction, mode)) == qualifier]
        for full_tag, attrs, line, _ in nodes:
            tag = full_tag.rsplit(".", 1)[-1]
            props = {key.removeprefix(ANDROID): value for key, value in attrs.items() if key.startswith(ANDROID)}
            condition = f"When Android inflates <{tag}> from this layout."
            foreground = props.get("textColor")
            background = props.get("background")
            size = dimension(props.get("textSize"), "sp")
            if foreground or (background and color(background, android=True)):
                first_colors.setdefault(module, (source.file, line))
            text_view = tag.endswith(("TextView", "EditText", "Button", "CheckBox", "Switch")) or "text" in props
            if background and (foreground or text_view) and background.startswith(("@drawable/", "@mipmap/")):
                report.skip("CONTRAST", f"Drawable background may contain an image or gradient. {condition}", source.file, line)
            elif foreground and background:
                bold = "bold" in props.get("textStyle", "").split("|")
                minimum = 3.0 if size is not None and (size >= 24 or (size >= 56 / 3 and bold)) else 4.5
                if not modes:
                    report.skip("CONTRAST", f"Layout resource qualifiers require device verification. {condition}", source.file, line)
                seen_pairs = set()
                for mode in modes:
                    pair = (android_color(foreground, variants, mode), android_color(background, variants, mode))
                    if pair in seen_pairs:
                        continue
                    seen_pairs.add(pair)
                    qualifier_label = "-".join(part for part in mode if part and (part != "notnight" or qualifier.endswith("notnight")))
                    context = f"in the {qualifier_label or 'default'} resource configuration for <{tag}>"
                    if None in pair:
                        report.skip("CONTRAST", f"Android color reference or qualifiers require device verification {context}.", source.file, line)
                    elif "alpha" in props and props["alpha"] not in {"1", "1.0"}:
                        report.skip("CONTRAST", f"View alpha requires a rendered backdrop check {context}.", source.file, line)
                    else:
                        inspect_contrast(report, source.file, line, *pair, minimum, context, android=True)
            if size is not None and size < 12:
                report.add("FONT", "medium", source.file, line, f"textSize: {size:g}sp (target 12sp)", condition,
                           "Increase textSize and verify at increased system font scale.")
            if props.get("textSize", "").endswith("px"):
                report.add("FONT", "low", source.file, line, f"textSize: {props['textSize']}", condition,
                           "Use sp so the text follows the user's system font scale.")
            control = tag.endswith(("Button", "CheckBox", "Switch", "Toggle")) or props.get("clickable") == "true" or "onClick" in props
            if control:
                for axis in ("Width", "Height"):
                    raw = re.sub(r"dip$", "dp", props.get("layout_" + axis.lower(), ""))
                    extent = dimension(raw, "dp")
                    if extent is not None and extent < 48:
                        report.add("TOUCH", "medium", source.file, line, f"Declared {axis.lower()} {extent:g}dp (target 48dp)", condition,
                                   "Provide a touch target of at least 48dp and verify the actual hit bounds.")
            name = props.get("contentDescription", "")
            decorative = props.get("importantForAccessibility") in {"no", "noHideDescendants"}
            image = tag.endswith(("ImageButton", "ImageView"))
            if image and not decorative and (not name or (name == "@null" and control)):
                report.add("LABEL" if control else "ALT", "medium", source.file, line,
                           f"<{tag}> has no contentDescription", condition,
                           "Supply a localized contentDescription or explicitly mark a decorative image.")
    for module, (file, line) in first_colors.items():
        if module not in night:
            report.add("DARK", "low", file, line, "Explicit colors; no night-qualified colors or layouts found",
                       "Switch Android to night mode in this resource set.", "Supply night resources or verified theme-aware colors.")


def inspect_states(source, report):
    content = re.sub(r"<!--[\s\S]*?-->", blank, source.text)
    content = SCRIPT_COMMENTS.sub(lambda m: blank(m) if m[0].startswith(("/*", "//")) else m[0], content)
    match = LIST_OR_REQUEST.search(content)
    if match:
        missing = [state for state, pattern in STATE_MARKERS.items() if not re.search(pattern, content, re.I)]
        if missing:
            report.add("STATES", "low", source.file, source.line(match.start()),
                       f"No local markers for {', '.join(missing)} (heuristic)",
                       "Exercise empty data, a pending request, and a failed request on the owning screen.",
                       "Verify parent-provided states and add handling for any missing states.", heuristic=True)


def scan(argument, min_severity="low", *, include_hidden=False):
    root = scan_root(argument)
    report = Report()
    sources = load_sources(root, report, include_hidden=include_hidden)
    dynamic_names = dynamic_focus = False
    script_theme = None
    for source in sources:
        suffix = Path(source.file).suffix.lower()
        if suffix in SCRIPTS | {".jsx", ".tsx"}:
            scripts = ((source.text, 0),)
        elif suffix not in CSS and suffix != ".xml":
            markup = re.sub(r"<!--[\s\S]*?-->", blank, source.text)
            scripts = ((match[1], match.start(1)) for match in SCRIPT_REGION.finditer(markup))
        else:
            continue
        for script, offset in scripts:
            dynamic_names |= bool(NAME_MUTATION.search(script))
            dynamic_focus |= bool(FOCUS_MUTATION.search(script))
            if script_theme is None:
                content = SCRIPT_COMMENTS.sub(lambda m: blank(m) if m[0].startswith(("/*", "//")) else m[0], script)
                match = THEME_SCRIPT.search(content)
                if match:
                    script_theme = source.file, source.line(offset + match.start()), "theme selection in script"
    rules, elements, android = [], [], []
    for source in sources:
        suffix = Path(source.file).suffix.lower()
        if suffix in SCRIPTS:
            continue
        if suffix == ".xml":
            android.append(source)
            continue
        rules.extend(source_styles(source))
        if suffix not in CSS:
            nodes = parse_elements(source)
            elements.extend(nodes)
            inspect_markup(source, nodes, report, dynamic_names=dynamic_names)
            inspect_states(source, report)
            for node in nodes:
                rule = inline_rule(source, node)
                if rule:
                    rules.append(rule)
                elif "style" in node.attrs:
                    line = source.line(node.start)
                    report.skip("SOURCE", "Inline style has no supported static declarations.", source.file, line)
                    rules.append(Rule(source.file, f"inline <{node.tag}>", (), [Declaration("all", "", line)],
                                      tag=node.tag, attrs=node.attrs, uncertainty="Inline style requires runtime verification.",
                                      element=node))
    inspect_web(rules, elements, report, dynamic_focus=dynamic_focus, script_theme=script_theme)
    inspect_android(android, report)
    report.skip("RUNTIME", "Browser rendering, computed styles, image contrast, target bounds, focus order, accessible names, and the viewport/theme/state/text-scale matrix require runtime verification.")
    report.skip("SOURCE", "External styles, unsupported selector intersections, inherited styles, generated markup, and omitted source files can affect the results.")
    if android:
        report.skip("ANDROID", "Android themes, runtime font scale, hit areas, resource selection, and the accessibility tree require device or emulator verification.")
    if not rules and not elements and not android:
        report.skip("SOURCE", "No supported interface declarations or elements were read. For Android XML, scan res itself or a parent containing res/layout* and res/values*/colors.xml.")
    return redact_report({
        "rules_version": RULES_VERSION,
        "files_scanned": len(sources),
        "min_severity": min_severity,
        "findings": sorted((item for item in report.findings if SEVERITY[item["severity"]] >= SEVERITY[min_severity]),
                           key=lambda item: (-SEVERITY[item["severity"]], item["file"], item["line"], item["code"], item["measured"])),
        "not_checked": sorted(report.not_checked, key=lambda item: (
            item.get("file", ""), item.get("line", 0), item["code"], item["reason"]
        )),
    })


def markdown(report):
    def literal(value):
        value = " ".join(str(value).split())
        fence = "\x60" * (1 + max((len(run) for run in re.findall(r"\x60+", value)), default=0))
        return f"{fence} {value} {fence}"

    def location(item):
        return literal(f"{item['file']}:{item['line']}" if "line" in item else item["file"])

    lines = ["# Prooflith UI audit", "",
             f"Rules version **{report['rules_version']}** | Files scanned **{report['files_scanned']}** | Minimum severity **{report['min_severity']}**",
             "", "## Findings", ""]
    if not report["findings"]:
        lines.append("No findings at the selected severity.")
    for item in report["findings"]:
        marker = " | heuristic" if item.get("heuristic") else ""
        if item.get("candidate"):
            marker += f" | candidate: {item['candidate']}"
        lines.extend([f"- **{item['code']}** | {item['severity']}{marker} | {location(item)}",
                      f"  - Measured {literal(item['measured'])}",
                      f"  - Reproduce {literal(item['condition'])}",
                      f"  - Suggested fix {item['suggestion']}"])
    lines.extend(["", "## Not checked", ""])
    for item in report["not_checked"]:
        prefix = f"{location(item)} | " if "file" in item else ""
        lines.append(f"- **{item['code']}** | {prefix}{literal(item['reason'])}")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("scan", help="scan source files inside a folder")
    command.add_argument("folder")
    command.add_argument("--format", choices=("md", "json"), default="md")
    command.add_argument("--min-severity", choices=tuple(SEVERITY), default="low")
    command.add_argument("--include-hidden", action="store_true", help="include supported files in hidden paths")
    args = parser.parse_args(argv)
    try:
        report = scan(args.folder, args.min_severity, include_hidden=args.include_hidden)
    except (OSError, ValueError) as error:
        command.error(redact(str(error)))
    if args.format == "json":
        print(json.dumps(report, indent=2, ensure_ascii=True))
    else:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(errors="backslashreplace")
        print(markdown(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
