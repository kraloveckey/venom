# Contribution Guidelines

> [!IMPORTANT]
> Your pull request should have a clear, descriptive title. Please carefully read everything in [Adding to this list](#adding-to-this-list) before opening an issue or pull request.

------

## Table of Contents

- [Contribution Guidelines](#contribution-guidelines)
  - [Table of Contents](#table-of-contents)
  - [Adding to this list](#adding-to-this-list)
  - [Formatting and Typography Rules](#formatting-and-typography-rules)
  - [Quality and Scope Criteria](#quality-and-scope-criteria)
  - [Updating your Pull Request](#updating-your-pull-request)

------

## Adding to this list

Please ensure your pull request adheres to the following guidelines:

* **Check for duplicates first:** Search `README.md` and previous issues/pull requests before submitting to ensure the tool or resource is not already listed.
* **Strict alphabetical order:** Every entry **must** be inserted in **alphabetical order (case-insensitive)** within its target category or subcategory. Do **not** append new items to the bottom of a section unless they belong there alphabetically.
* **One item per pull request:** Make an individual pull request for each suggestion with a clear commit message (for example, `Add ToolName to Web Reconnaissance Tools`).
* **Keep categories alphabetical:** If you propose a new category or subcategory, place both the section and its entry in `## Overview` (Table of Contents) in alphabetical order.
* **Human authorship only:** Commits must not include AI co-author trailers (such as `Co-Authored-By: Claude`, `Copilot`, `Cursor`, or similar bot accounts).

------

## Formatting and Typography Rules

All entries in `README.md` are validated automatically in CI. Please follow this exact syntax:

```markdown
* [`Item Name`](https://example.com/) – Concise, objective description ending with a period.
```

* **Backticks around item names:** Wrap the linked name in backticks inside square brackets: ``[`Item Name`](https://...)``.
* **Dashes and hyphens:**
  * Use an **en-dash** (`–`, `U+2013`) surrounded by single spaces (` – `) between the link and its description.
  * Use a standard **hyphen** (`-`, `U+002D`) for compound words (such as `open-source` or `command-line`).
  * **Never** use long em-dashes (Unicode `U+2014`) anywhere in the repository.
* **Clean URLs:**
  * Always include the full `https://` scheme (or `http://` only if the site does not support TLS).
  * Strip all marketing, referral, or analytics query parameters (`?utm_source=...`, `?ref=...`, `?tab=readme-ov-file`, etc.).
* **Clean descriptions:**
  * Write solely in **English** with proper spelling and grammar.
  * Keep descriptions factual, concise, and free of promotional buzzwords. End every description with a period (`.`).
  * Remove any trailing whitespace before committing.

------

## Quality and Scope Criteria

* **Relevant to InfoSec:** Submissions must directly relate to information security, penetration testing, red/blue teaming, DFIR, OSINT, cryptography, or infrastructure hardening. General-purpose productivity or marketing tools are out of scope.
* **Open-source preferred:** Free and open-source tools are strongly preferred. If a tool is proprietary, commercial, or freemium, state that clearly and transparently in the description (for example, `(paid, 14-day free trial)` or `Commercial SaaS platform for...`), and link to a public landing or documentation page rather than a closed login wall.

Thank you for helping keep **Venom** accurate, clean, and useful!

------

## Updating your Pull Request

Sometimes a maintainer will ask you to adjust your pull request before it is merged – typically due to alphabetical ordering, dash formatting, or description clarity. Automated CI checks will also highlight any formatting issues directly on your pull request.
