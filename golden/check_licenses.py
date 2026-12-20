#!/usr/bin/env python3
"""Offline license-policy gate for agentrsi-core (ADR-015).

Applies the ``[licenses] allow`` list from ``deny.toml`` to every package
reported by ``cargo metadata --locked`` for all three workspaces (root plus the
SQLite and PostgreSQL store crates). Any package without an evaluable SPDX
expression, or whose expression is not satisfied by the allow list, fails.

``cargo-deny`` (run in CI) enforces the same policy together with bans,
sources and advisories; this script makes the license check reproducible on a
developer machine without extra binaries.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tomllib
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORE = HERE.parent
DENY_TOML = CORE / "deny.toml"
MANIFESTS = [
    ("workspace", CORE / "Cargo.toml"),
    ("sqlite-store", CORE / "crates" / "agentrsi-store-sqlite" / "Cargo.toml"),
    ("postgres-store", CORE / "crates" / "agentrsi-store-postgres" / "Cargo.toml"),
]


class ParseError(ValueError):
    pass


def tokenize(expression: str) -> list[str]:
    tokens: list[str] = []
    index = 0
    while index < len(expression):
        char = expression[index]
        if char.isspace():
            index += 1
        elif char in "()":
            tokens.append(char)
            index += 1
        elif char == "/":
            # Legacy Cargo slash syntax (`MIT/Apache-2.0`) means OR.
            tokens.append("OR")
            index += 1
        else:
            start = index
            while index < len(expression) and not expression[index].isspace() and expression[index] not in "()/":
                index += 1
            tokens.append(expression[start:index])
    return tokens


class Parser:
    def __init__(self, tokens: list[str]):
        self.tokens = tokens
        self.pos = 0

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self):
        token = self.peek()
        if token is None:
            raise ParseError("unexpected end of license expression")
        self.pos += 1
        return token

    def parse(self):
        node = self.parse_or()
        if self.peek() is not None:
            raise ParseError(f"unexpected token `{self.peek()}`")
        return node

    def parse_or(self):
        node = self.parse_and()
        while self.peek() == "OR":
            self.take()
            node = ("or", node, self.parse_and())
        return node

    def parse_and(self):
        node = self.parse_primary()
        while self.peek() == "AND":
            self.take()
            node = ("and", node, self.parse_primary())
        return node

    def parse_primary(self):
        token = self.take()
        if token == "(":
            node = self.parse_or()
            if self.take() != ")":
                raise ParseError("unbalanced parentheses")
            return node
        if token in (")", "AND", "OR", "WITH"):
            raise ParseError(f"unexpected token `{token}`")
        if self.peek() == "WITH":
            self.take()
            exception = self.take()
            if exception in (")", "AND", "OR", "WITH"):
                raise ParseError("missing exception identifier after WITH")
            return ("with", token, exception)
        return ("id", token)


def satisfies(node, allowed: set[str]) -> bool:
    kind = node[0]
    if kind == "id":
        return node[1] in allowed
    if kind == "with":
        return f"{node[1]} WITH {node[2]}" in allowed
    if kind == "and":
        return satisfies(node[1], allowed) and satisfies(node[2], allowed)
    if kind == "or":
        return satisfies(node[1], allowed) or satisfies(node[2], allowed)
    raise AssertionError(f"unknown node {node}")


def load_allowed() -> list[str]:
    with DENY_TOML.open("rb") as handle:
        deny = tomllib.load(handle)
    allow = deny.get("licenses", {}).get("allow")
    if not isinstance(allow, list) or not allow:
        raise SystemExit("deny.toml must define a non-empty [licenses] allow list")
    return [str(item) for item in allow]


def cargo_metadata(manifest: Path) -> dict:
    cargo = os.environ.get("CARGO", "cargo")
    command = [
        cargo,
        "metadata",
        "--manifest-path",
        str(manifest),
        "--locked",
        "--format-version",
        "1",
    ]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise SystemExit(
            f"cargo metadata failed for {manifest} (run `cargo fetch --locked` first):\n{result.stderr.strip()}"
        )
    return json.loads(result.stdout)


def main() -> int:
    allowed_list = load_allowed()
    allowed = set(allowed_list)
    packages: dict[tuple[str, str], dict] = {}
    for _, manifest in MANIFESTS:
        metadata = cargo_metadata(manifest)
        for package in metadata.get("packages", []):
            packages[(package["name"], package["version"])] = package

    failures = []
    expressions: Counter[str] = Counter()
    for (name, version), package in sorted(packages.items()):
        expression = package.get("license")
        if not expression:
            failures.append(
                {
                    "package": f"{name}@{version}",
                    "reason": "no SPDX license expression",
                    "license_file": package.get("license_file"),
                }
            )
            continue
        expressions[expression] += 1
        try:
            node = Parser(tokenize(expression)).parse()
        except ParseError as error:
            failures.append(
                {
                    "package": f"{name}@{version}",
                    "expression": expression,
                    "reason": f"unparseable expression: {error}",
                }
            )
            continue
        if not satisfies(node, allowed):
            failures.append(
                {
                    "package": f"{name}@{version}",
                    "expression": expression,
                    "reason": "expression not satisfied by deny.toml allow list",
                }
            )
    summary = {
        "packages": len(packages),
        "allowed_licenses": allowed_list,
        "expressions": dict(sorted(expressions.items())),
    }
    if failures:
        print(
            json.dumps(
                {"status": "fail", "failures": failures, **summary},
                indent=2,
                sort_keys=True,
            )
        )
        return 1
    print(json.dumps({"status": "pass", **summary}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
