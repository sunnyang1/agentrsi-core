"""Locate the built PyO3 module and print a directory for PYTHONPATH.

Works on Windows (agentrsi_py.dll -> agentrsi_py.pyd) and POSIX
(libagentrsi_py.so -> agentrsi_py.so). Used by CI and local conformance runs.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")) / "debug"


def main() -> None:
    candidates = [
        (TARGET / "agentrsi_py.dll", "agentrsi_py.pyd"),
        (TARGET / "libagentrsi_py.so", "agentrsi_py.so"),
        (TARGET / "agentrsi_py.so", "agentrsi_py.so"),
    ]
    for source, name in candidates:
        if source.exists():
            out = Path(tempfile.gettempdir()) / "agentrsi-binding-path" / name
            out.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, out)
            print(out.parent)
            return
    raise SystemExit(f"PyO3 module not found under {TARGET}; run: cargo build -p agentrsi-py")


if __name__ == "__main__":
    main()
