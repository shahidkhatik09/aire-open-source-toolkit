"""Offline static-site checks for small teams; standard library only."""
import argparse
import json
import os
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit

VERSION = "1.3.0"
HTML_SUFFIXES = {".html", ".htm"}


@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    code: str
    message: str


class Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags = []
        self.title = []
        self.in_title = False
        self.label_depth = 0
        self._label_stack = []
        self.nonempty_label_fors = set()
        self.wrapped_controls = set()
        self.label_stack = []
        self.explicit_label_text = {}

    def handle_starttag(self, tag, attrs):
        attr_dict = dict(attrs)
        self.tags.append((tag, attr_dict, self.getpos()[0]))
        if tag == "title":
            self.in_title = True
        if tag == "label":
            self.label_depth += 1
            self._label_stack.append([attr_dict.get("for"), []])
            self.label_stack.append([dict(attrs).get("for"), []])
        elif tag in {"input", "select", "textarea"} and self.label_depth:
            self.wrapped_controls.add(len(self.tags) - 1)
        if tag == "img" and self.label_stack:
            alt = (dict(attrs).get("alt") or "").strip()
            if alt:
                for entry in self.label_stack:
                    entry[1].append(alt)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False
        if tag == "label":
            self.label_depth = max(0, self.label_depth - 1)
            if self._label_stack:
                for_id, parts = self._label_stack.pop()
                if for_id and "".join(parts).strip():
                    self.nonempty_label_fors.add(for_id)
            if self.label_stack:
                for_value, parts = self.label_stack.pop()
                if for_value:
                    text = "".join(parts).strip()
                    if text:
                        self.explicit_label_text[for_value] = (
                            self.explicit_label_text.get(for_value, "") + " " + text
                        ).strip()

    def handle_data(self, data):
        if self.in_title:
            self.title.append(data)
        if self._label_stack:
            self._label_stack[-1][1].append(data)
        for entry in self.label_stack:
            entry[1].append(data)

    @property
    def ids(self):
        return {attrs["id"] for _, attrs, _ in self.tags if attrs.get("id")}

    @property
    def anchors(self):
        return self.ids | {attrs["name"] for tag, attrs, _ in self.tags
                           if tag == "a" and attrs.get("name")}

    @property
    def has_base(self):
        return any(tag == "base" and attrs.get("href") for tag, attrs, _ in self.tags)


def html_files(root):
    """Yield site HTML paths without descending into hidden or linked directories."""
    for directory, dirs, files in os.walk(root, followlinks=False):
        parent = Path(directory)
        safe_dirs = []
        for name in sorted(dirs):
            child = parent / name
            try:
                # Also skip junction-like paths whose resolved location differs.
                if (not name.startswith(".") and name != "node_modules"
                        and not child.is_symlink() and child.resolve() == child):
                    safe_dirs.append(name)
            except (OSError, RuntimeError):
                continue
        dirs[:] = safe_dirs
        for name in sorted(files):
            if not name.startswith(".") and Path(name).suffix.lower() in HTML_SUFFIXES:
                yield parent / name


def read_page(file):
    page = Page()
    page.feed(file.read_text(encoding="utf-8-sig"))
    page.close()
    return page


def local_target(root, page, value):
    """Resolve a local URL without requesting network resources."""
    try:
        parts = urlsplit(value)
        path = unquote(parts.path)
    except (ValueError, UnicodeError):
        return None
    if parts.scheme or parts.netloc or not path or value.startswith("//"):
        return None
    if "\\" in path or "\x00" in path or (os.name == "nt" and ":" in path):
        raise ValueError("Invalid local URL path")
    base = root if path.startswith("/") else page.parent
    result = (base / path.lstrip("/")).resolve()
    if not result.is_relative_to(root):
        raise ValueError("Local reference resolves outside the site root")
    if result.is_dir():
        result = (result / "index.html").resolve()
        if not result.is_relative_to(root):
            raise ValueError("Directory index resolves outside the site root")
    return result


def display_path(value):
    """Show a bounded, control-character-safe path without query or fragment."""
    path = urlsplit(value).path
    return "".join(c if c.isprintable() else "?" for c in path)[:180]


def scan(root):
    root = Path(root).resolve()
    if not root.is_dir():
        raise ValueError("Site root must be a directory")
    findings = []
    pages = {}

    def add(file, code, message, line=1):
        findings.append(Finding(file.relative_to(root).as_posix(), line, code, message))

    # Parse each page once so fragment references can be checked across pages.
    for file in html_files(root):
        try:
            if file.is_symlink() or not file.resolve().is_relative_to(root):
                add(file, "UNSAFE_FILE", "Skipped a linked or out-of-root file")
                continue
            pages[file] = read_page(file)
        except (OSError, UnicodeError, ValueError, RuntimeError):
            add(file, "READ_ERROR", "Could not read or parse the HTML as UTF-8")

    titles = defaultdict(list)
    for file, page in pages.items():
        title = " ".join("".join(page.title).split())
        if not title:
            add(file, "TITLE", "Missing or empty page title")
        else:
            titles[title.casefold()].append(file)
        if not any(tag == "html" and (attrs.get("lang") or "").strip()
                   for tag, attrs, _ in page.tags):
            add(file, "LANG", "Missing document language")
        if not any(tag == "meta" and (attrs.get("name") or "").lower() == "viewport"
                   for tag, attrs, _ in page.tags):
            add(file, "VIEWPORT", "Missing viewport declaration")
        if not any(tag == "meta" and (attrs.get("name") or "").lower() == "description"
                   and (attrs.get("content") or "").strip()
                   for tag, attrs, _ in page.tags):
            add(file, "DESCRIPTION", "Missing or empty meta description")
        if page.has_base:
            add(file, "BASE_UNSUPPORTED", "Page uses a base URL; local URL checks skipped")
        associated_labels = page.nonempty_label_fors
        associated_labels = {for_value for for_value, text in page.explicit_label_text.items()
                             if text.strip()}
        page_ids = page.ids
        seen_ids = set()
        for index, (tag, attrs, line) in enumerate(page.tags):
            element_id = attrs.get("id")
            if element_id:
                if element_id in seen_ids:
                    add(file, "DUPLICATE_ID", "Duplicate HTML id attribute", line)
                seen_ids.add(element_id)
            if tag == "img" and "alt" not in attrs:
                add(file, "IMAGE_ALT", "Image lacks an alt attribute; use empty alt for decorative images", line)
            if tag in {"input", "select", "textarea"}:
                kind = (attrs.get("type") or "text").lower()
                if tag != "input" or kind not in {"hidden", "button", "submit", "reset", "image"}:
                    labelled_by = (attrs.get("aria-labelledby") or "").split()
                    has_name = (index in page.wrapped_controls
                                or bool(element_id and element_id in associated_labels)
                                or bool((attrs.get("aria-label") or "").strip())
                                or bool((attrs.get("title") or "").strip())
                                or bool(labelled_by and all(i in page_ids for i in labelled_by)))
                    if not has_name:
                        add(file, "CONTROL_LABEL", "Form control may lack an accessible label", line)
            if page.has_base:
                continue
            keys = {
                "a": ("href",), "area": ("href",), "link": ("href",), "script": ("src",),
                "img": ("src",), "source": ("src",), "video": ("src", "poster"),
                "audio": ("src",), "iframe": ("src",), "track": ("src",),
            }.get(tag, ())
            for key in keys:
                value = (attrs.get(key) or "").strip()
                if not value:
                    continue
                try:
                    parts = urlsplit(value)
                    if parts.scheme or parts.netloc or value.startswith("//"):
                        continue
                    target = local_target(root, file, value)
                    if target is not None and not target.is_file():
                        add(file, "BROKEN_LOCAL", f"Missing local {key}: {display_path(value)}", line)
                        continue
                    if tag == "a" and parts.fragment:
                        fragment = unquote(parts.fragment).split(":~:", 1)[0]
                        destination = pages.get(target or file)
                        if destination and fragment and fragment.lower() != "top" and fragment not in destination.anchors:
                            add(file, "BROKEN_FRAGMENT", "Link points to a missing section ID or named anchor", line)
                except (ValueError, OSError, RuntimeError):
                    add(file, "UNSAFE_PATH", f"Skipped invalid or unsafe local {key}", line)

    for peers in titles.values():
        if len(peers) > 1:
            for file in peers:
                add(file, "DUPLICATE_TITLE", "Page title is reused by another scanned page")
    findings.sort(key=lambda item: (item.file, item.line, item.code, item.message))
    return {"pages_checked": len(pages), "findings": [asdict(f) for f in findings]}


def sarif(report):
    """Create a SARIF 2.1.0 report for compatible code-review tools."""
    findings = report["findings"]
    codes = sorted({f["code"] for f in findings})
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "AIRE Check", "version": VERSION,
                                "rules": [{"id": c, "shortDescription": {"text": c.replace("_", " ").title()}}
                                          for c in codes]}},
            "results": [{
                "ruleId": f["code"],
                "level": "warning",
                "message": {"text": f["message"]},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": quote(f["file"], safe="/")},
                    "region": {"startLine": f["line"]}
                }}]
            } for f in findings]
        }]
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", help="Directory containing HTML pages")
    formats = parser.add_mutually_exclusive_group()
    formats.add_argument("--json", action="store_true", help="Legacy alias for --format json")
    formats.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    parser.add_argument("--ignore", action="append", default=[], metavar="CODE",
                        help="Filter a finding code; repeat for multiple codes")
    parser.add_argument("--version", action="version", version=VERSION)
    args = parser.parse_args(argv)
    try:
        report = scan(args.root)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    if args.ignore:
        report["findings"] = [f for f in report["findings"] if f["code"] not in args.ignore]
    if args.json or args.format == "json":
        print(json.dumps(report, ensure_ascii=True, indent=2))
    elif args.format == "sarif":
        print(json.dumps(sarif(report), ensure_ascii=True, indent=2))
    else:
        print(f"Pages checked: {report['pages_checked']}")
        for finding in report["findings"]:
            print(f"{finding['file']}:{finding['line']} [{finding['code']}] {finding['message']}")
        print(f"Findings: {len(report['findings'])}")
    return int(bool(report["findings"]) or not report["pages_checked"])


if __name__ == "__main__":
    sys.exit(main())
