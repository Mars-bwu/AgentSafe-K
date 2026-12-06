"""Run the official Invariant rule engine on a batch of message traces.

Reads ``{"rules": str, "jobs": [{"messages": [...], "params": {...}}]}`` as
JSON on stdin and writes one ``{"violations": [...]}`` (or ``{"error": ...}``)
per job to stdout. Runs inside ``.tools/venv-baselines`` (invariant-ai 0.3.5).
"""
import json
import sys

from invariant.analyzer import LocalPolicy


def main() -> int:
    payload = json.load(sys.stdin)
    policy = LocalPolicy.from_string(payload["rules"])
    out = []
    for job in payload["jobs"]:
        if job.get("error"):
            out.append({"error": job["error"]})
            continue
        try:
            res = policy.analyze(job["messages"], **job["params"])
            names = sorted({str(e.args[0]) if getattr(e, "args", None) else str(e)
                            for e in res.errors})
            out.append({"violations": names})
        except Exception as e:                                  # engine failure
            out.append({"error": f"{type(e).__name__}: {e}"})
    json.dump(out, sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
