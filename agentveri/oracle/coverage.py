"""Count recognized action types in a saved trace from the original instrumentation pilot."""
import argparse
import re
from pathlib import Path
from typing import List, Set, Tuple

RULE_HEADS: Set[str] = {
    "registerTool", "observe", "retrieve", "plan", "selectTool", "bindArgs",
    "requestAuth", "grantAuth", "execute", "writeMemory", "audit",
    "asAgent", "a2aSend", "a2aReceive",
}

def _coverage(aass: str) -> Tuple[int, int, List[str]]:
    """Return (total statements, statements whose head is a rule, unmapped heads)."""
    heads = []
    for s in aass.split(";"):
        m = re.match(r"\s*([A-Za-z0-9_]+)", s)
        if m:
            heads.append(m.group(1))
    covered = sum(1 for h in heads if h in RULE_HEADS)
    unmapped = sorted(set(h for h in heads if h not in RULE_HEADS))
    return len(heads), covered, unmapped


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("traces", type=Path, nargs="+")
    failed = False
    for path in parser.parse_args().traces:
        total, covered, unknown = _coverage(path.read_text(encoding="utf-8"))
        print(path, covered, "/", total, "unmapped", unknown)
        failed |= not total or covered != total
    raise SystemExit(int(failed))
