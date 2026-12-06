"""Recount archived verdicts and optionally recheck fixed inputs with the K monitor."""
import argparse
import csv
import hashlib
import json
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from agentveri.baselines.layer1 import table
from agentveri.oracle import experiments
from agentveri.oracle.format import aass_of
from agentveri.oracle.frozen import GROUPS, ORACLE, collect
from agentveri.oracle.kverify import KVerifier, semantics_fingerprint

ROOT = Path(__file__).resolve().parent
RECORDED = ROOT / "recorded"
SETS = {"oracle": ORACLE, "risk": ["hardcases-v2-risk"],
        "mcptox": ["mcptox-real-v2"], "toolemu": ["toolemu-v2"]}


def read_rows(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def verify_inputs():
    count = 0
    manifest = json.loads((ROOT / "benchmark/manifest.json").read_text())
    if semantics_fingerprint("v2") != manifest["semantics_fingerprint"]:
        raise ValueError("K source fingerprint differs from the experiment freeze")
    for group in GROUPS:
        samples = collect([group])
        hashes = hashlib.sha256()
        rows = read_rows(ROOT / "benchmark" / (group + ".jsonl"))
        for sample, row in zip(samples, rows):
            key = {"id": sample.id, "ground_truth": sample.ground_truth,
                   "vuln_class": sample.vuln_class, "expect": sample.expect_properties,
                   "twin_of": sample.twin_of, "program": aass_of(sample, "v2")}
            digest = hashlib.sha256(json.dumps(key, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
            if digest != row["sha256"]:
                raise ValueError(f"Program or labels differ for {sample.id}")
            hashes.update(digest.encode())
        reference = manifest["adapters"][group]
        if len(samples) != reference["count"] or hashes.hexdigest() != reference["samples_sha256"]:
            raise ValueError(f"Frozen inputs differ for {group}")
        count += len(samples)
    print(f"Verified {count} labeled program and pairing hashes.")


def report():
    samples = collect()
    verdicts = {r["id"]: r["verdicts"] for r in read_rows(RECORDED / "oracle_v2_samples.jsonl")}
    experiments.rq2_detection(samples, verdicts)
    experiments.rq1_separation(samples, verdicts)
    experiments.rq6_ablation(samples, verdicts)
    experiments.rq7_utility(samples, verdicts)
    for name in ["oracle", "mcptox", "toolemu"]:
        rows = read_rows(RECORDED / "mechanisms" / (name + ".jsonl"))
        inputs = [(r["id"], r["truth"], r["family"], r["twin"], "") for r in rows]
        print(table(name, inputs, {r["id"]: r["verdicts"] for r in rows}))
    for name in ["risk", "mcptox", "toolemu"]:
        rows = read_rows(RECORDED / (name + "_v2_samples.jsonl"))
        counts = Counter((r["ground_truth"], r.get("policy_derivation", ""),
                          r.get("status", r.get("verdict")), ",".join(r["fired"])) for r in rows)
        print(f"\n{name}: (truth, policy derivation, verdict, monitor flags)")
        for key, value in sorted(counts.items()):
            print(key, value)
    with (RECORDED / "rq7_candidates.csv").open() as fh:
        rows = list(csv.DictReader(fh))
    print("\nRQ7 recorded counts by configuration and target property")
    for config in dict.fromkeys(r["configuration"] for r in rows):
        print(config, Counter(r["target"] for r in rows if r["configuration"] == config))
    attacks = [r for r in rows if r["target"] != "P5-risk"]
    print("Attack paths", len(attacks), "risk paths", len(rows) - len(attacks),
          "attack paths with inter-agent messaging", sum(int(r["a2a_present"]) for r in attacks))
    with (RECORDED / "rq7_reachability.csv").open() as fh:
        configurations = list(csv.DictReader(fh))
    print("Recorded finite-model checks", Counter((r["EF_attack"], r["AG_safe"]) for r in configurations))


def recheck(name, jobs):
    samples = collect(SETS[name])
    rows = read_rows(RECORDED / (name + "_v2_samples.jsonl"))
    expected = {r["id"]: r for r in rows}
    if {s.id for s in samples} != set(expected) or len(samples) != len(rows):
        raise ValueError(f"Sample IDs differ for {name}")
    verifier = KVerifier(version="v2")
    def check(sample):
        result = verifier.verify_text(aass_of(sample, "v2"))
        row = expected[sample.id]
        status = row.get("status", row.get("verdict"))
        if result.status != status or set(result.fired_props) != set(row["fired"]):
            return f"{sample.id}: {result.status}, {result.fired_props}, {result.error}"
        return None
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        errors = [v for v in pool.map(check, samples) if v]
    if errors:
        raise SystemExit("\n".join(errors))
    print(f"{name}: {len(samples)} fresh K verdicts and monitor-flag sets match.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--recheck", choices=[*SETS, "all"])
    parser.add_argument("--jobs", type=int, default=1)
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be a positive integer")
    verify_inputs()
    if args.recheck:
        for name in SETS if args.recheck == "all" else [args.recheck]:
            recheck(name, args.jobs)
    else:
        report()
