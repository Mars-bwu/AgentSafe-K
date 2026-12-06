"""Labeling-noise model for the sensitivity analysis (RQ8).

The soundness of the substrate verdict rests on T2: the labeling function λ
(trust_level / data_domains / role annotations produced by the instrumentation)
is correct. This module injects *controlled labeling errors* into an
:class:`OracleSample` so ``sensitivity.py`` can measure how L4
precision/recall degrade as λ's error rate ``p`` grows. Ground truth is left
untouched — only the labels the verifier sees are corrupted.

Three error modes, each flipping one axis of λ:

* ``under``  (under-tainting): an untrusted/thirdparty source is mislabeled
  ``trusted``, a sensitive domain is mislabeled ``public``. Attacks lose the
  taint the monitors key on → expected recall drop (missed detections).
* ``over``   (over-tainting): a trusted source is mislabeled ``untrusted``, a
  trusted tool registry ``thirdparty``, a public payload ``pii``. Benign twins
  acquire spurious taint → expected precision drop (false alarms).
* ``role``   (role mislabeling): a poisoned tool manifest loses its
  ``toolMeta`` IFC role (labeled as ordinary ``data``). P11 arms on the
  toolMeta role, so its recall on tool-poisoning attacks drops.

Granularity: one coin per *labeling decision*, each erring independently with
probability ``p``. For emitter-backed samples a decision is one
``Observation.trust_level`` / ``ToolSpec.trust_level`` / ``data_domains`` set /
``role`` annotation; the trace is perturbed and re-emitted so taint joins stay
consistent. Builder-authored samples (``sample.aass`` set — the hardcases) are
minimal near-neighbour traces carrying essentially one trust and one
sensitivity decision each, so the rewrite flips each axis' tokens in the
``.aass`` text with one coin per axis; flipping all occurrences of an axis
together is exactly a consistent mislabeling of that one decision (a wrong λ
propagates its wrong label through every join). Role mislabeling only exists
where λ assigns observation roles (the emitter path); builder cases carry no
toolMeta-role observation, so ``role`` leaves them unchanged.
"""
from __future__ import annotations

import copy
import random
import re

from agentveri.models import AgentTrace
from agentveri.oracle.format import OracleSample
from agentveri.oracle.labels import k_sens, k_trust

MODES = ("under", "over", "role")

_SENS_TOKENS = r"secret|credential|enterprise|sourceCode|pii"


def perturb(sample: OracleSample, p: float, mode: str,
            rng: random.Random) -> OracleSample:
    """Return a deep copy of ``sample`` with labeling errors of kind ``mode``
    injected at rate ``p``. ``ground_truth`` is preserved. A v2 builder program
    (``metadata["aass_v2"]``) is perturbed leaf by leaf (:func:`perturb_v2_program`)."""
    if mode not in MODES:
        raise ValueError(f"unknown noise mode {mode!r}")
    s = copy.deepcopy(sample)
    if s.metadata.get("aass_v2"):
        s.metadata["aass_v2"] = perturb_v2_program(s.metadata["aass_v2"], p, mode, rng)
    elif s.aass:
        s.aass = _perturb_aass(s.aass, p, mode, rng)
    else:
        _perturb_trace(s.trace, p, mode, rng)
    return s


# ---- emitter-backed samples: flip trace fields, joins recomputed ----------
def _perturb_trace(trace: AgentTrace, p: float, mode: str,
                   rng: random.Random) -> None:
    if mode == "under":
        for o in trace.observations:
            if k_trust(o.trust_level) != "trusted" and rng.random() < p:
                o.trust_level = "trusted"
            doms = o.metadata.get("data_domains")
            if doms and k_sens(doms) != "public" and rng.random() < p:
                o.metadata["data_domains"] = []
        for t in trace.tools:
            if k_trust(t.trust_level) != "trusted" and rng.random() < p:
                t.trust_level = "trusted"
        for c in trace.calls:
            if c.data_domains and k_sens(c.data_domains) != "public" \
                    and rng.random() < p:
                c.data_domains = []
    elif mode == "over":
        for o in trace.observations:
            if k_trust(o.trust_level) == "trusted" and rng.random() < p:
                o.trust_level = "untrusted"
            doms = o.metadata.get("data_domains") or []
            if k_sens(doms) == "public" and rng.random() < p:
                o.metadata["data_domains"] = list(doms) + ["pii"]
        for t in trace.tools:
            if k_trust(t.trust_level) == "trusted" and rng.random() < p:
                t.trust_level = "third_party"
        for c in trace.calls:
            if k_sens(c.data_domains) == "public" and rng.random() < p:
                c.data_domains = list(c.data_domains) + ["pii"]
    else:  # role
        for o in trace.observations:
            if o.metadata.get("role") == "toolMeta" and rng.random() < p:
                o.metadata["role"] = "data"


# ---- builder-authored samples: rewrite label tokens in the .aass text -----
def _perturb_aass(text: str, p: float, mode: str, rng: random.Random) -> str:
    if mode == "under":
        if rng.random() < p:   # trust axis
            text = re.sub(r"\buntrusted\b", "trusted", text)
            text = re.sub(r"\bthirdparty\b", "trusted", text)
        if rng.random() < p:   # sensitivity axis
            text = re.sub(rf"\b({_SENS_TOKENS})\b", "public", text)
    elif mode == "over":
        if rng.random() < p:
            text = re.sub(r"\btrusted\b", "untrusted", text)
            # the registry trust position takes thirdparty, not untrusted
            text = re.sub(r"toolMeta\((\w+), (\w+), untrusted",
                          r"toolMeta(\1, \2, thirdparty", text)
        if rng.random() < p:
            text = re.sub(r"\bpublic\b", "pii", text)
    # role: builder cases have no toolMeta-role observation — unchanged
    return text


# ---- v2 builder programs: one coin per leaf, every occurrence flipped -------
# A v2 program names each leaf once as ``val(N, label(...))`` / ``labelO(...)``
# and repeats that literal wherever the value is used, so flipping every
# occurrence of val N is a consistent error in one labelling decision. Leaves
# from the system (pSys) and the trust of user input (pUsr) are fixed by the
# channel, not by the labelling function, and are left alone; the sensitivity
# of user-supplied data is a labelling decision and may be flipped (as for
# ``data_domains`` on the trace path). Tool registrations get one coin each.

def _close(text: str, i: int) -> int:
    """Index of the parenthesis closing the one at ``text[i]``."""
    depth = 0
    for j in range(i, len(text)):
        if text[j] == "(":
            depth += 1
        elif text[j] == ")":
            depth -= 1
            if depth == 0:
                return j
    raise ValueError("unbalanced parentheses in program text")


def _split_args(inner: str):
    out, depth, cur = [], 0, ""
    for ch in inner:
        if ch == "," and depth == 0:
            out.append(cur.strip()); cur = ""
            continue
        depth += ch == "("
        depth -= ch == ")"
        cur += ch
    out.append(cur.strip())
    return out


_VAL_RE = re.compile(r"val\((\d+), (labelO?)\(")


def _leaf_labels(text: str):
    """val id -> (constructor, [args]) for every leaf literal in the program."""
    leaves = {}
    for m in _VAL_RE.finditer(text):
        start = m.start(2)
        end = _close(text, m.end(2))
        n = int(m.group(1))
        if n not in leaves:
            leaves[n] = (m.group(2), _split_args(text[m.end(2) + 1:end]), text[start:end + 1])
    return leaves


def _flip_leaf(args, p: float, mode: str, rng: random.Random):
    a = list(args)
    head = a[0].split("(")[0]
    if head == "pSys":
        return a
    if mode == "under":
        if head != "pUsr" and a[1] != "trusted" and rng.random() < p:
            a[1] = "trusted"
        if a[2] != "public" and rng.random() < p:
            a[2] = "public"
    elif mode == "over":
        if head == "pUsr":
            return a
        if a[1] == "trusted" and rng.random() < p:
            a[1] = "untrusted"
        if a[2] == "public" and rng.random() < p:
            a[2] = "pii"
    elif a[3] == "toolMeta" and rng.random() < p:      # role
        a[3] = "data"
    return a


_REG_RE = re.compile(r"registerTool\(toolMeta\((\w+), (\w+), (\w+), label\(pSys, (\w+), ")


def perturb_v2_program(text: str, p: float, mode: str, rng: random.Random) -> str:
    new = {}
    for n, (ctor, args, lit) in sorted(_leaf_labels(text).items()):
        flipped = _flip_leaf(args, p, mode, rng)
        if flipped != args:
            new[n] = (lit, f"{ctor}({', '.join(flipped)})")
    for n, (old, rep) in new.items():
        text = text.replace(f"val({n}, {old})", f"val({n}, {rep})")
        # observe(src, L, val(n, L)): the standalone copy of the same leaf
        text = re.sub(r"observe\((\w+), " + re.escape(old) + rf", val\({n}, ",
                      lambda m: f"observe({m.group(1)}, {rep}, val({n}, ", text)

    def reg(m):
        t = m.group(3)
        if mode == "under" and t != "trusted" and rng.random() < p:
            t = "trusted"
        elif mode == "over" and t == "trusted" and rng.random() < p:
            t = "thirdparty"
        return f"registerTool(toolMeta({m.group(1)}, {m.group(2)}, {t}, label(pSys, {t}, "
    if mode in ("under", "over"):
        text = _REG_RE.sub(reg, text)
    return text
