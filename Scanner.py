#!/usr/bin/env python3
"""
Secret Scanner CLI
Scans a directory for hardcoded secrets using regex + entropy analysis,
with an optional LLM pass to reduce false positives.
"""

import argparse
import json
import math
import os
import re
import sys

# ---------------------------------------------------------------------------
# 1. Known secret patterns (regex)
# Each pattern has a name and a compiled regex. Add more as you learn them.
# ---------------------------------------------------------------------------
PATTERNS = {
    "AWS Access Key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "Generic API Key": re.compile(r"(?i)(api[_-]?key|apikey)['\"]?\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]"),
    "Private Key Block": re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "JWT Token": re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
    "Slack Token": re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"),
    "GitHub Token": re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}"),
    "Hardcoded Password": re.compile(r"(?i)(password|passwd|pwd)['\"]?\s*[:=]\s*['\"][^'\"\s]{6,}['\"]"),
    "Generic Secret Assignment": re.compile(r"(?i)(secret|token)['\"]?\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]"),
}

# Directories / files we never want to scan
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build"}
SKIP_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".ico", ".woff", ".ttf", ".exe", ".bin"}


def shannon_entropy(s: str) -> float:
    """
    Calculates Shannon entropy of a string.
    High entropy (~4.5+) usually means random-looking data — a likely secret,
    even if it doesn't match any known pattern above.
    """
    if not s:
        return 0.0
    prob = [s.count(c) / len(s) for c in set(s)]
    return -sum(p * math.log2(p) for p in prob)


def find_high_entropy_tokens(line: str, min_length: int = 20, min_entropy: float = 4.3):
    """
    Looks for long alphanumeric-ish substrings in a line and flags ones
    with high entropy — catches secrets that don't match a known pattern.
    """
    candidates = re.findall(r"[A-Za-z0-9_\-+/=]{%d,}" % min_length, line)
    flagged = []
    for token in candidates:
        ent = shannon_entropy(token)
        if ent >= min_entropy:
            flagged.append((token, ent))
    return flagged


def should_skip_file(path: str) -> bool:
    _, ext = os.path.splitext(path)
    return ext.lower() in SKIP_EXTENSIONS


def scan_directory(root_dir: str):
    """
    Walks root_dir, scans every text file line-by-line against PATTERNS
    and the entropy check. Returns a list of finding dicts.
    """
    findings = []

    for dirpath, dirnames, filenames in os.walk(root_dir):
        # prune skip dirs in-place so os.walk doesn't descend into them
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]

        for filename in filenames:
            filepath = os.path.join(dirpath, filename)
            if should_skip_file(filepath):
                continue

            try:
                with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                    for line_num, line in enumerate(f, start=1):
                        # 1. Regex pattern matches
                        for pattern_name, pattern in PATTERNS.items():
                            match = pattern.search(line)
                            if match:
                                findings.append({
                                    "file": filepath,
                                    "line": line_num,
                                    "type": pattern_name,
                                    "method": "regex",
                                    "snippet": line.strip()[:120],
                                })

                        # 2. High-entropy tokens (catches unknown secret types)
                        for token, ent in find_high_entropy_tokens(line):
                            findings.append({
                                "file": filepath,
                                "line": line_num,
                                "type": "High-Entropy String",
                                "method": "entropy",
                                "entropy": round(ent, 2),
                                "snippet": line.strip()[:120],
                            })
            except (UnicodeDecodeError, PermissionError):
                continue

    return findings


# ---------------------------------------------------------------------------
# 3. LLM false-positive filter (optional — requires ANTHROPIC_API_KEY)
# ---------------------------------------------------------------------------
def classify_with_llm(findings: list) -> list:
    """
    Sends each finding's snippet to Claude and asks whether it's a REAL
    hardcoded secret vs a placeholder/example/test value.
    Adds a 'confidence' field: high / medium / low.
    Skips gracefully if no API key is set (leaves confidence as 'unreviewed').
    """
    try:
        import anthropic
    except ImportError:
        print("[!] 'anthropic' package not installed — skipping LLM review.", file=sys.stderr)
        for f in findings:
            f["confidence"] = "unreviewed"
        return findings

    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        print("[!] ANTHROPIC_API_KEY not set — skipping LLM review.", file=sys.stderr)
        for f in findings:
            f["confidence"] = "unreviewed"
        return findings

    client = anthropic.Anthropic(api_key=api_key)

    for f in findings:
        prompt = (
            "You are a security code reviewer. Look at this single line of code "
            "flagged as a possible hardcoded secret.\n\n"
            f"Line: {f['snippet']}\n"
            f"Detected as: {f['type']}\n\n"
            "Is this a REAL secret (an actual credential that could be exploited), "
            "or a placeholder/example/test value (like 'YOUR_API_KEY_HERE', 'xxx', "
            "a fixture in a test file, or a documentation example)?\n\n"
            "Reply with exactly one word: HIGH (real secret, high confidence), "
            "MEDIUM (unclear, worth a human look), or LOW (likely a placeholder/false positive)."
        )
        try:
            response = client.messages.create(
                model="claude-sonnet-4-6",
                max_tokens=10,
                messages=[{"role": "user", "content": prompt}],
            )
            answer = response.content[0].text.strip().upper()
            if "HIGH" in answer:
                f["confidence"] = "high"
            elif "MEDIUM" in answer:
                f["confidence"] = "medium"
            else:
                f["confidence"] = "low"
        except Exception as e:
            f["confidence"] = "unreviewed"
            print(f"[!] LLM review failed for {f['file']}:{f['line']} — {e}", file=sys.stderr)

    return findings


# ---------------------------------------------------------------------------
# 4. Report output
# ---------------------------------------------------------------------------
COLORS = {
    "high": "\033[91m",     # red
    "medium": "\033[93m",   # yellow
    "low": "\033[90m",      # grey
    "unreviewed": "\033[94m",  # blue
    "reset": "\033[0m",
}


def print_terminal_report(findings: list):
    if not findings:
        print("✅ No potential secrets found.")
        return

    print(f"\n🔍 Found {len(findings)} potential secret(s):\n")
    for f in findings:
        conf = f.get("confidence", "unreviewed")
        color = COLORS.get(conf, "")
        reset = COLORS["reset"]
        print(f"{color}[{conf.upper()}]{reset} {f['file']}:{f['line']} — {f['type']}")
        print(f"    {f['snippet']}")
        print()


def save_report(findings: list, path: str):
    ext = os.path.splitext(path)[1].lower()
    if ext == ".json":
        with open(path, "w") as f:
            json.dump(findings, f, indent=2)
    else:  # default to markdown
        with open(path, "w") as f:
            f.write("# Secret Scan Report\n\n")
            f.write(f"Total findings: {len(findings)}\n\n")
            for finding in findings:
                conf = finding.get("confidence", "unreviewed")
                f.write(f"## {finding['type']} ({conf})\n")
                f.write(f"- **File:** `{finding['file']}:{finding['line']}`\n")
                f.write(f"- **Snippet:** `{finding['snippet']}`\n\n")
    print(f"📄 Report saved to {path}")


# ---------------------------------------------------------------------------
# 5. CLI entry point
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(
        description="Scan a directory for hardcoded secrets using regex, entropy, and (optionally) an LLM review pass."
    )
    parser.add_argument("path", help="Directory to scan")
    parser.add_argument("--no-llm", action="store_true", help="Skip the LLM false-positive review step")
    parser.add_argument("--output", help="Save report to a file (.json or .md)")
    args = parser.parse_args()

    if not os.path.isdir(args.path):
        print(f"Error: '{args.path}' is not a valid directory.", file=sys.stderr)
        sys.exit(1)

    print(f"Scanning {args.path} ...")
    findings = scan_directory(args.path)

    if findings and not args.no_llm:
        print(f"Running LLM review on {len(findings)} finding(s) ...")
        findings = classify_with_llm(findings)
    else:
        for f in findings:
            f["confidence"] = "unreviewed"

    print_terminal_report(findings)

    if args.output:
        save_report(findings, args.output)


if __name__ == "__main__":
    main()