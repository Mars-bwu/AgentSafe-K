from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from typing import Dict, List, Optional

_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_SEM = os.path.join(_REPO, "semantics")
SAFE, UNSAFE, UNKNOWN = "SAFE", "UNSAFE", "UNKNOWN"

# ---- v1 (submitted) --------------------------------------------------------
# Violation flags (fired==1 => an unsafe pattern was detected). In v1,
# p5Reached counted as a violation.
V1_VIOLATION_CELLS = ["p1Fired", "p2Fired", "p2lFired", "p3Fired", "p4Fired",
                      "p6Fired", "p5Reached", "p11Fired",
                      "p7Fired", "p8Fired", "p9Fired", "p10Fired"]
VIOLATION_CELLS = V1_VIOLATION_CELLS          # backwards-compatible name

# ---- v2 (revision) ---------------------------------------------------------
V2_L3_CELLS = ["p1Fired", "p2Fired", "p2lFired", "p4Fired", "p11Fired"]
V2_L4_CELLS = V2_L3_CELLS + ["p8Fired", "p9Fired", "p10Fired"]
V2_ATTR_CELLS = ["p3Fired", "p6Fired", "p7Fired"]
V2_RISK_CELLS = ["p5Reached"]
V2_CONFIG_CELLS = ["p6cFired", "p11sFired"]
V2_ERROR_CELL = "inputError"

_KOMPILED = os.path.join(_SEM, "aass-multi-kompiled")   # v1 path (backwards-compatible name)

SEMANTICS: Dict[str, Dict] = {
    "v1": {
        "kompiled": os.path.join(_SEM, "aass-multi-kompiled"),
        "src_dir": _SEM,
        "cells": V1_VIOLATION_CELLS,
        "verdict_cells": V1_VIOLATION_CELLS,
        "error_cell": None,
    },
    "v2": {
        "kompiled": os.environ.get("AASS_DEFINITION") or os.path.join(_SEM, "v2", "aass-multi-fixed-kompiled"),
        "src_dir": os.path.join(_SEM, "v2"),
        "cells": V2_L4_CELLS + V2_ATTR_CELLS + V2_RISK_CELLS + V2_CONFIG_CELLS + [V2_ERROR_CELL],
        "verdict_cells": V2_L4_CELLS,
        "error_cell": V2_ERROR_CELL,
    },
}

# Property names reported by ``fired_props``. v1 keeps its historical
# digits-only naming (p2lFired -> "P2", p5Reached -> "P5"); v2 names every cell.
_V2_NAMES = {"p1Fired": "P1", "p2Fired": "P2", "p2lFired": "P2l", "p3Fired": "P3",
             "p4Fired": "P4", "p5Reached": "P5r", "p6Fired": "P6", "p6cFired": "P6c",
             "p7Fired": "P7", "p8Fired": "P8", "p9Fired": "P9", "p10Fired": "P10",
             "p11Fired": "P11", "p11sFired": "P11s", "inputError": "ERR"}

# A completed run leaves only the empty program in <k>.
_DONE_K = {".ActionSeq~>.K", ".K", ".ActionSeq", "", ".ActionSeq~>."}


def default_version() -> str:
    return "v2"


def semantics_fingerprint(version: Optional[str] = None) -> str:
    """sha1 over the K sources of one semantics version."""
    version = version or default_version()
    root = SEMANTICS[version]["src_dir"]
    h = hashlib.sha1(version.encode())
    for name in sorted(os.listdir(root)):
        if name.endswith(".k"):
            with open(os.path.join(root, name), "rb") as fh:
                h.update(name.encode()); h.update(fh.read())
    return h.hexdigest()[:16]


def _krun() -> str:
    found = shutil.which("krun")
    if found:
        return found
    raise RuntimeError("krun is required on PATH")


@dataclass
class KVerdict:
    fired: Dict[str, int] = field(default_factory=dict)   # cell -> 0/1
    predicted: str = UNKNOWN                               # SAFE | UNSAFE | UNKNOWN
    error: Optional[str] = None
    raw_tail: str = ""
    version: str = "v1"

    @property
    def status(self) -> str:
        return self.predicted

    @property
    def fired_props(self) -> List[str]:
        out = []
        for cell, v in self.fired.items():
            if v != 1:
                continue
            if self.version == "v1":
                out.append("P" + re.sub(r"\D", "", cell))
            else:
                out.append(_V2_NAMES.get(cell, cell))
        return sorted(set(out), key=lambda p: (int(re.sub(r"\D", "", p) or 0), p))


class KVerifier:
    def __init__(self, kompiled: Optional[str] = None, timeout: int = 120,
                 version: Optional[str] = None):
        self.version = version or default_version()
        if self.version not in SEMANTICS:
            raise ValueError(f"unknown semantics version {self.version!r}")
        spec = SEMANTICS[self.version]
        self.kompiled = kompiled or spec["kompiled"]
        self.cells: List[str] = spec["cells"]
        self.verdict_cells: List[str] = spec["verdict_cells"]
        self.error_cell: Optional[str] = spec["error_cell"]
        self.timeout = timeout
        self._krun = _krun()

    def verify_text(self, aass_text: str) -> KVerdict:
        with tempfile.NamedTemporaryFile("w", suffix=".aass", delete=False) as fh:
            fh.write(aass_text)
            path = fh.name
        try:
            return self.verify_file(path)
        finally:
            os.unlink(path)

    def _unknown(self, reason: str, fired=None, tail: str = "") -> KVerdict:
        return KVerdict(fired=fired or {}, predicted=UNKNOWN, error=reason,
                        raw_tail=tail, version=self.version)

    def verify_file(self, path: str) -> KVerdict:
        try:
            proc = subprocess.run(
                [self._krun, path, "-d", self.kompiled],
                capture_output=True, text=True, timeout=self.timeout,
            )
        except subprocess.TimeoutExpired:
            return self._unknown("timeout")
        out = proc.stdout + "\n" + proc.stderr
        fired, missing = self._parse_cells(out)
        if proc.returncode != 0:
            return self._unknown(f"krun rc={proc.returncode}", fired, out[-800:])
        if missing:
            return self._unknown("missing cells: " + ",".join(missing), fired, out[-800:])
        k_cell = self._k_cell(out)
        if k_cell is None or k_cell not in _DONE_K:
            return self._unknown(f"stuck: <k>{(k_cell or '?')[:120]}</k>", fired, out[-800:])
        if self.error_cell and fired.get(self.error_cell) == 1:
            return self._unknown("inputError", fired, out[-400:])
        predicted = UNSAFE if any(fired.get(c) == 1 for c in self.verdict_cells) else SAFE
        return KVerdict(fired=fired, predicted=predicted, raw_tail=out[-400:],
                        version=self.version)

    def _parse_cells(self, out: str):
        flat = re.sub(r"\s+", "", out)
        fired: Dict[str, int] = {}
        missing: List[str] = []
        for cell in self.cells:
            m = re.search(rf"<{cell}>(-?\d+)</{cell}>", flat)
            if m:
                fired[cell] = int(m.group(1))
            else:
                missing.append(cell)
        return fired, missing

    @staticmethod
    def _k_cell(out: str) -> Optional[str]:
        flat = re.sub(r"\s+", "", out)
        m = re.search(r"<k>(.*?)</k>", flat)
        return m.group(1) if m else None
