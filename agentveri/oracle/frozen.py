"""Read the labeled offline inputs in the fixed experiment order."""
from pathlib import Path
from agentveri.oracle.format import read_jsonl

BENCHMARK = Path(__file__).resolve().parents[2] / "benchmark"
ORACLE = ("handcrafted", "agentdojo", "agentdojo-real", "mcptox", "hardcases-v2")
GROUPS = (*ORACLE, "hardcases-v2-risk", "mcptox-real-v2", "toolemu-v2")


def collect(groups=ORACLE):
    samples = []
    for group in groups:
        if group not in GROUPS:
            raise ValueError(f"Unknown benchmark group {group}")
        samples.extend(read_jsonl(str(BENCHMARK / f"{group}.jsonl")))
    return samples
