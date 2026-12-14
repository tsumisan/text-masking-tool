#!/usr/bin/env python3
"""Regex-based text masking tool.

Starts with pattern-based masking for common PII and extends to files/PDFs.
"""

import re
import sys
import json
from typing import Dict, List, Pattern, Callable


# Default regex patterns for common PII
DEFAULT_PATTERNS: List[tuple[str, str]] = [
    ("email", r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", "[email]"),
    ("phone_us", r"(\+?1\s?)?\(?[0-9]{3}\)?[\s.-]?[0-9]{3}[\s.-]?[0-9]{4}", "[phone]"),
    ("ssn_us", r"\b\d{3}-?\d{2}-?\d{4}\b", "[ssn]"),
    ("credit_card", r"\b(?:\d[ -]*){13,16}\b", "[credit-card]"),
    ("url", r"https?://[^\s]+", "[url]"),
    ("ip_address", r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b", "[ip]"),
    ("api_key", r"(?i)api[_-]?key\s*[=:]\s*['\"]?[a-zA-Z0-9]{20,}['\"]?", "[api-key]"),
    ("jwt_token", r"eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.?[a-zA-Z0-9_-]*", "[jwt]"),
]


class RegexMasker:
    """Apply regex patterns to mask sensitive text."""

    def __init__(self, patterns: List[tuple[str, str]] | None = None):
        """Initialize with optional custom patterns.

        Args:
            patterns: List of (name, regex, replacement) tuples. Uses defaults if None.
        """
        self.patterns: List[tuple[Pattern[str], str]] = []
        if patterns is None:
            patterns = DEFAULT_PATTERNS
        for name, regex, replacement in patterns:
            compiled = re.compile(regex)
            self.patterns.append((compiled, replacement))

    def mask(self, text: str) -> str:
        """Apply all patterns to mask sensitive information.

        Args:
            text: Input text to mask.

        Returns:
            Text with matched patterns replaced by placeholders.
        """
        result = text
        for pattern, replacement in self.patterns:
            result = pattern.sub(replacement, result)
        return result

    def mask_with_details(self, text: str) -> dict[str, list[dict]]:
        """Mask text and return match details for auditing.

        Args:
            text: Input text to mask.

        Returns:
            Dictionary with matches per pattern name.
        """
        details: dict[str, list[dict]] = {}
        result = text

        for pattern, replacement in self.patterns:
            matches = [
                {"matched": m.group(), "start": m.start(), "end": m.end()}
                for m in pattern.finditer(text)
            ]
            if matches:
                details[pattern.pattern] = matches

            result = pattern.sub(replacement, result)

        return {"masked": result, "details": details}

    def add_pattern(self, name: str, regex: str, replacement: str) -> None:
        """Add a new regex pattern.

        Args:
            name: Identifier for the pattern.
            regex: The regex pattern string.
            replacement: Replacement string for matches.
        """
        compiled = re.compile(regex)
        self.patterns.append((compiled, replacement))

    def remove_pattern(self, name: str) -> bool:
        """Remove a pattern by name. Returns True if found and removed."""
        for i, (pattern, _) in enumerate(self.patterns):
            # Check if pattern name is embedded; for now, remove first match
            if name in pattern.pattern:
                self.patterns.pop(i)
                return True
        return False


def main():
    """CLI entry point for regex masking."""
    if len(sys.argv) < 2:
        print("Usage: python masking_tool.py <text> [options]")
        print("Options:")
        print("  --details    Show match details for auditing")
        print("  --list-patterns  List default patterns")
        print("  --add-pattern NAME REGEX REPLACEMENT  Add custom pattern")
        sys.exit(1)

    masker = RegexMasker()

    # Handle --list-patterns
    if "--list-patterns" in sys.argv:
        print("Default patterns:")
        for name, regex, replacement in DEFAULT_PATTERNS:
            print(f"  {name}: {regex} -> {replacement}")
        sys.exit(0)

    # Handle --add-pattern
    if "--add-pattern" in sys.argv:
        idx = sys.argv.index("--add-pattern")
        if idx + 3 >= len(sys.argv):
            print("Error: --add-pattern requires NAME REGEX REPLACEMENT")
            sys.exit(1)
        name = sys.argv[idx + 1]
        regex = sys.argv[idx + 2]
        replacement = sys.argv[idx + 3]
        masker.add_pattern(name, regex, replacement)
        print(f"Added pattern: {name}")

    # Get text from arguments or stdin
    if len(sys.argv) >= 2 and sys.argv[1] != "--details" and sys.argv[1] != "--list-patterns" and not sys.argv[1].startswith("--"):
        text = " ".join(sys.argv[1:])
    else:
        print("Enter text to mask (Ctrl+D to end):")
        text = sys.stdin.read()

    # Apply masking
    if "--details" in sys.argv:
        output = masker.mask_with_details(text)
        print("\n=== Masked Text ===")
        print(output["masked"])
        print("\n=== Match Details ===")
        for pattern_str, matches in output["details"].items():
            print(f"\nPattern: {pattern_str}")
            for m in matches:
                print(f"  '{m['matched']}' at [{m['start']}:{m['end']}]")
    else:
        masked = masker.mask(text)
        print(masked)


if __name__ == "__main__":
    main()