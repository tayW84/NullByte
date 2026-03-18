#!/usr/bin/env python3
"""Audit local character validation rules and derive blocked characters.

This tool is intentionally defensive: it evaluates candidate characters against
user-supplied validation rules so engineers can understand which characters
their own filters reject. It does not send network traffic or attempt to probe
remote systems.
"""

from __future__ import annotations

import argparse
import json
import re
import string
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

PRESETS = {
    "printable": string.printable,
    "letters": string.ascii_letters,
    "digits": string.digits,
    "punctuation": string.punctuation,
    "shell-meta": "&|;$><`(){}[]!*?~\\\"'",
}


@dataclass(frozen=True)
class ValidationRules:
    allowed_characters: set[str] | None = None
    allowed_regex: re.Pattern[str] | None = None
    blocked_characters: set[str] | None = None
    min_codepoint: int | None = None
    max_codepoint: int | None = None

    def evaluate(self, candidate: str) -> tuple[bool, list[str]]:
        reasons: list[str] = []
        codepoint = ord(candidate)

        if self.allowed_characters is not None and candidate not in self.allowed_characters:
            reasons.append("not present in allowlist")

        if self.allowed_regex is not None and not self.allowed_regex.fullmatch(candidate):
            reasons.append("does not match allowed regex")

        if self.blocked_characters is not None and candidate in self.blocked_characters:
            reasons.append("present in explicit blocklist")

        if self.min_codepoint is not None and codepoint < self.min_codepoint:
            reasons.append(f"below minimum codepoint {self.min_codepoint}")

        if self.max_codepoint is not None and codepoint > self.max_codepoint:
            reasons.append(f"above maximum codepoint {self.max_codepoint}")

        return (len(reasons) == 0, reasons)


@dataclass(frozen=True)
class AuditResult:
    character: str
    codepoint: int
    allowed: bool
    reasons: list[str]

    def as_dict(self) -> dict[str, object]:
        display = self.character
        if self.character == "\n":
            display = "\\n"
        elif self.character == "\t":
            display = "\\t"
        elif self.character == "\r":
            display = "\\r"

        return {
            "character": display,
            "codepoint": self.codepoint,
            "allowed": self.allowed,
            "reasons": self.reasons,
        }


def load_character_file(path: str | None) -> str:
    if not path:
        return ""
    return Path(path).read_text(encoding="utf-8")


def build_charset(args: argparse.Namespace) -> str:
    pieces: list[str] = []
    if args.charset:
        pieces.append(args.charset)
    if args.charset_file:
        pieces.append(load_character_file(args.charset_file))
    for preset in args.preset:
        pieces.append(PRESETS[preset])

    if not pieces:
        pieces.append(PRESETS["printable"])

    ordered: list[str] = []
    seen: set[str] = set()
    for ch in "".join(pieces):
        if ch not in seen:
            ordered.append(ch)
            seen.add(ch)
    return "".join(ordered)


def parse_rules(args: argparse.Namespace) -> ValidationRules:
    allowlist = None
    if args.allowlist or args.allowlist_file:
        allowlist = set((args.allowlist or "") + load_character_file(args.allowlist_file))

    blocklist = None
    if args.blocklist or args.blocklist_file:
        blocklist = set((args.blocklist or "") + load_character_file(args.blocklist_file))

    allowed_regex = re.compile(args.allow_regex) if args.allow_regex else None

    return ValidationRules(
        allowed_characters=allowlist,
        allowed_regex=allowed_regex,
        blocked_characters=blocklist,
        min_codepoint=args.min_codepoint,
        max_codepoint=args.max_codepoint,
    )


def audit_characters(characters: Iterable[str], rules: ValidationRules) -> list[AuditResult]:
    results: list[AuditResult] = []
    for character in characters:
        allowed, reasons = rules.evaluate(character)
        results.append(
            AuditResult(
                character=character,
                codepoint=ord(character),
                allowed=allowed,
                reasons=reasons,
            )
        )
    return results


def format_text_report(results: list[AuditResult]) -> str:
    allowed = [result for result in results if result.allowed]
    blocked = [result for result in results if not result.allowed]

    lines = [
        f"Total characters tested: {len(results)}",
        f"Allowed: {len(allowed)}",
        f"Blocked: {len(blocked)}",
        "",
        "Blocked characters:",
    ]

    if not blocked:
        lines.append("  (none)")
    else:
        for result in blocked:
            entry = result.as_dict()
            lines.append(
                f"  {entry['character']} (U+{result.codepoint:04X}): {', '.join(result.reasons)}"
            )

    lines.extend(["", "Suggested blacklist string:"])
    lines.append("  " + "".join(result.character for result in blocked))
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Audit local character validation rules and derive a blocked-character "
            "blacklist for defensive input review."
        )
    )
    parser.add_argument("--charset", help="Characters to test directly.")
    parser.add_argument("--charset-file", help="File containing additional characters to test.")
    parser.add_argument(
        "--preset",
        action="append",
        choices=sorted(PRESETS),
        default=[],
        help="Named character preset to include. Can be supplied multiple times.",
    )
    parser.add_argument("--allowlist", help="Characters that are allowed.")
    parser.add_argument("--allowlist-file", help="File containing allowed characters.")
    parser.add_argument("--blocklist", help="Characters that should be treated as blocked.")
    parser.add_argument("--blocklist-file", help="File containing blocked characters.")
    parser.add_argument(
        "--allow-regex",
        help="Regex that each character must match to be considered allowed.",
    )
    parser.add_argument("--min-codepoint", type=int, help="Minimum accepted Unicode codepoint.")
    parser.add_argument("--max-codepoint", type=int, help="Maximum accepted Unicode codepoint.")
    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    characters = build_charset(args)
    rules = parse_rules(args)
    results = audit_characters(characters, rules)

    if args.format == "json":
        payload = {
            "tested": len(results),
            "allowed": sum(1 for result in results if result.allowed),
            "blocked": sum(1 for result in results if not result.allowed),
            "results": [result.as_dict() for result in results],
            "suggested_blacklist": "".join(result.character for result in results if not result.allowed),
        }
        json.dump(payload, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        print(format_text_report(results))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
