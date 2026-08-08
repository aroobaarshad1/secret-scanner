# Secret Scanner CLI

A command-line tool that scans a codebase for hardcoded secrets API keys,
tokens, passwords, and private keys using a three-layer detection approach:
**regex patterns → entropy analysis → LLM review.**

## Why three layers?

1 Regex catches known secret formats (AWS keys, JWTs, Slack tokens, etc.)
  fast and with zero cost, but it only catches secrets it already knows the
  shape of.
2 Entropy analysis catches secrets regex misses — any long, random-looking
  string gets flagged, regardless of format. This is what makes the tool
  useful against custom/unknown token formats, not just the well-known ones.
3 LLM review solves the biggest weakness of regex+entropy scanners:
  false positives. A string like `"YOUR_API_KEY_HERE"` or a test fixture can
  look exactly like a real secret to a regex/entropy check. An LLM pass reads
  the surrounding context and downgrades obvious placeholders, so the output
  is a short, reviewable list instead of hundreds of noisy matches.

This mirrors how production tools like Gitleaks or TruffleHog work (regex +
entropy), with the LLM step added to reduce the manual triage burden.

## Example output

```
🔍 Found 4 potential secret(s):

[HIGH] test_target/config.py:2 — Generic API Key
    API_KEY = "REPLACE_WITH_EXAMPLE_KEY_1234567890"

[HIGH] test_target/config.py:3 — AWS Access Key
    AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"

[LOW] test_target/config.py:5 — Generic API Key
    placeholder_key = "YOUR_API_KEY_HERE"
```

## Installation

```bash
git clone https://github.com/<your-username>/secret-scanner.git
cd secret-scanner
pip install -r requirements.txt
export ANTHROPIC_API_KEY="your-key-here"   # optional, enables LLM review
```

## Usage

```bash
# Basic scan (regex + entropy only)
python3 scanner.py /path/to/project --no-llm

# Full scan with LLM false-positive review
python3 scanner.py /path/to/project

# Save a report
python3 scanner.py /path/to/project --output report.md
python3 scanner.py /path/to/project --output report.json
```

> **Note for VS Code / Windows users:** run this from an actual terminal
> (PowerShell, Command Prompt, or the integrated VS Code terminal) using the
> command above. Don't use the editor's "▶ Run" button — extensions like
> Code Runner default to a Unix-style command (`/usr/bin/env python3`) that
> doesn't exist on Windows and will fail with a path error unrelated to the
> script itself.

## How it works

1. Recursively walks the target directory, skipping `.git`, `node_modules`,
   virtual envs, and binary file types.
2. Each line is checked against a set of regex patterns for known secret
   formats.
3. Each line is also scanned for high-entropy substrings (Shannon entropy),
   catching secrets that don't match a known pattern.
4. If an API key is set, each finding is sent to Claude with its surrounding
   context and classified as `high` / `medium` / `low` confidence.
5. Results are printed to the terminal (color-coded by confidence) and can
   optionally be exported to Markdown or JSON.

## Limitations

. Only scans text files it can decode as UTF-8 — binary formats are skipped.
. Entropy thresholds are tuned generally; very short secrets or secrets
  disguised as normal words won't be caught.
. The LLM review step adds latency and API cost on large codebases — use
  `--no-llm` for a fast first pass.
. This is a portfolio/learning project, not a replacement for established
  tools like Gitleaks or TruffleHog in a real CI/CD pipeline.

## What I'd add next

. Pre-commit hook integration
. Git history scanning (not just current working tree)
 Custom pattern config file (YAML) instead of hardcoded patterns