#!/usr/bin/env python3
"""
Repository quality linter for kraloveckey/venom.

Validates:
1. No em-dashes (U+2014) or trailing whitespace anywhere in core Markdown files.
2. All tool entries in README.md follow `* [`Name`](https://...) – Description.`
   using an en-dash (U+2013) separator and valid URL schemes.
3. No marketing/tracking query parameters (utm_*, ref=, fbclid, gclid).
4. Strict case-insensitive alphabetical ordering within every tool section.
5. Table of Contents (`## Overview`) matches actual Markdown headings.
6. No duplicate URLs or duplicate item names across tool sections.
"""

import pathlib
import re
import sys
from collections import defaultdict

ROOT = pathlib.Path(__file__).resolve().parent.parent
README = ROOT / "README.md"
MARKDOWN_FILES = [
    ROOT / "README.md",
    ROOT / "CONTRIBUTING.md",
    ROOT / ".github" / "PULL_REQUEST_TEMPLATE.md",
    ROOT / ".github" / "ISSUE_TEMPLATE" / "tool_suggestion.md",
]

ITEM_RE = re.compile(r"^\* \[`([^`]+)`\]\(([^)]+)\) – (.+)$")
TRACKING_RE = re.compile(r"([?&](utm_[^=&]+|ref|fbclid|gclid)=)", re.IGNORECASE)


def gfm_slug(title: str) -> str:
    clean = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", title).strip().lower()
    clean = re.sub(r"[^\w\s-]", "", clean)
    return clean.replace(" ", "-")


def main() -> int:
    errors: list[str] = []

    # 1. Check em-dashes (U+2014) and trailing whitespace across Markdown files
    for md_path in MARKDOWN_FILES:
        if not md_path.exists():
            continue
        content = md_path.read_text(encoding="utf-8")
        rel = md_path.relative_to(ROOT)
        for line_no, line in enumerate(content.splitlines(), 1):
            if "\u2014" in line:
                errors.append(
                    f"{rel}:L{line_no}: Forbidden em-dash (U+2014) found; use en-dash (–) or hyphen (-)."
                )
            if line.endswith(" ") or line.endswith("\t"):
                errors.append(f"{rel}:L{line_no}: Trailing whitespace found.")

    lines = README.read_text(encoding="utf-8").splitlines()

    # 2. Check TOC anchors and all internal `#anchor` links vs actual headings
    in_toc = False
    toc_entries: list[tuple[int, str, str]] = []
    headings: list[tuple[int, int, str, str]] = []

    for i, line in enumerate(lines, 1):
        hm = re.match(r"^(#{1,6})\s+(.+)$", line)
        if hm:
            lvl = len(hm.group(1))
            title = hm.group(2).strip()
            slug = gfm_slug(title)
            headings.append((i, lvl, title, slug))
            if title == "Overview":
                in_toc = True
                continue
            elif in_toc:
                in_toc = False

        if in_toc:
            if line.startswith("------"):
                in_toc = False
            else:
                tm = re.match(r"^\s*-\s*\[([^\]]+)\]\(#([^)]+)\)$", line)
                if tm:
                    toc_entries.append((i, tm.group(1), tm.group(2)))

    heading_slugs = {slug for _, _, _, slug in headings}
    for ln, label, anchor in toc_entries:
        if anchor not in heading_slugs:
            errors.append(f"README.md:L{ln}: Broken TOC anchor [{label}](#{anchor}).")

    toc_anchors = {anchor for _, _, anchor in toc_entries}
    for ln, _lvl, title, slug in headings:
        if slug not in toc_anchors:
            errors.append(f"README.md:L{ln}: Heading '{title}' (#{slug}) is missing from Overview TOC.")

    # 3. Validate list items, alphabetical order, and duplicates
    in_tools = False
    current_section = ""
    section_items: dict[str, list[tuple[int, str, str]]] = defaultdict(list)
    seen_urls: dict[str, tuple[int, str, str]] = {}
    seen_names: dict[str, tuple[int, str]] = {}

    for i, line in enumerate(lines, 1):
        if line.startswith("# TOOLS AND RESOURCES"):
            in_tools = True
            continue
        if not in_tools:
            continue
        if line.startswith("## [Contributing]"):
            break

        hm = re.match(r"^(#{2,6})\s+(.+)$", line)
        if hm:
            current_section = f"{hm.group(2).strip()} (L{i})"
            continue

        if line.startswith(">"):
            continue

        if line.lstrip().startswith("*"):
            if "back to top" in line:
                continue
            m = ITEM_RE.match(line)
            if not m:
                errors.append(
                    f"README.md:L{i} [{current_section}]: Invalid item format. "
                    f"Expected `* [`Name`](https://...) – Description.` Got: {line[:100]}"
                )
                continue

            name, url, _desc = m.group(1), m.group(2), m.group(3)
            if not re.match(r"^(https?://|\./)", url):
                errors.append(f"README.md:L{i} [{current_section}]: URL missing https:// scheme: {url}")
            if TRACKING_RE.search(url):
                errors.append(f"README.md:L{i} [{current_section}]: Tracking query parameter in URL: {url}")

            section_items[current_section].append((i, name, url))

            key_name = name.casefold()
            if key_name in seen_names:
                prev_ln, prev_sec = seen_names[key_name]
                errors.append(
                    f"README.md:L{i} [{current_section}]: Duplicate item name '{name}' "
                    f"(already listed in {prev_sec} at L{prev_ln})."
                )
            else:
                seen_names[key_name] = (i, current_section)

            if url.startswith("http"):
                norm_url = url.rstrip("/").lower().replace("http://", "https://")
                if norm_url in seen_urls:
                    prev_ln, prev_sec, prev_name = seen_urls[norm_url]
                    errors.append(
                        f"README.md:L{i} [{current_section}]: Duplicate URL {url} for '{name}' "
                        f"(already listed as '{prev_name}' in {prev_sec} at L{prev_ln})."
                    )
                else:
                    seen_urls[norm_url] = (i, current_section, name)

    # Check alphabetical order within each section (case-insensitive)
    for sec, items in section_items.items():
        for idx in range(1, len(items)):
            prev_ln, prev_name, _ = items[idx - 1]
            curr_ln, curr_name, _ = items[idx]
            if curr_name.casefold() < prev_name.casefold():
                errors.append(
                    f"README.md:L{curr_ln} [{sec}]: Out of alphabetical order: "
                    f"'{curr_name}' appears after '{prev_name}' (L{prev_ln})."
                )

    if errors:
        print(f"Validation failed with {len(errors)} error(s):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    total_items = sum(len(v) for v in section_items.values())
    print(f"OK: Validated {total_items} items across {len(section_items)} sections with 0 errors.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
