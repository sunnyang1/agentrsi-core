"""Print a digest over Rust-canonical hashes of the whole legacy corpus.

The digest is locale/timezone independent and must match on every supported
platform. CI compares it against golden/cross_platform_digest.txt.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import agentrsi_py as kernel  # noqa: E402


def main() -> None:
    digest = hashlib.sha256()
    for line in (HERE / "corpus.jsonl").read_text(encoding="utf-8").splitlines():
        digest.update(kernel.legacy_hash_json(line).encode("ascii"))
    print(digest.hexdigest())


if __name__ == "__main__":
    main()
