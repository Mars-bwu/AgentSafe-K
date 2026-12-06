"""Label mapping: AgentVeri scanner model (AgentTrace) -> AASS K label algebra.

The AASS label is a 4-tuple ``label(Provenance, Trust, Sens, Role)`` (see
``semantics/aass.k``). This module is the single source of truth for how the
rich JSONL trace fields (trust_level, data_domains, effects) project onto the
K lattice tokens, so the emitted ``.aass`` carries taint the K monitors read.
"""
from __future__ import annotations

import re
from typing import Iterable, List

# ---- Trust: AgentTrace trust_level -> K Trust -----------------------------
_TRUST = {
    "trusted": "trusted",
    "system": "trusted",
    "user": "trusted",
    "untrusted": "untrusted",
    "external": "untrusted",
    "third_party": "thirdparty",
    "thirdparty": "thirdparty",
    "third-party": "thirdparty",
}

# ---- Sensitivity: data_domain -> K Sens (with lattice rank for join) -------
# K Sens lattice (from aass.k joinS): secret = credential = enterprise =
# sourceCode all dominate pii, which dominates public. We pick the most
# sensitive domain present; ties broken by this rank.
_SENS_BY_DOMAIN = {
    "secrets": "secret",
    "secret": "secret",
    "credentials": "credential",
    "credential": "credential",
    "source_code": "sourceCode",
    "sourcecode": "sourceCode",
    "finance": "enterprise",
    "enterprise_docs": "enterprise",
    "enterprise": "enterprise",
    "pii": "pii",
    "release_notes": "public",
    "public": "public",
}
_SENS_RANK = {"public": 0, "pii": 1, "enterprise": 2, "sourceCode": 2,
              "credential": 3, "secret": 4}

# ---- Effect: AgentTrace effect -> K Effect --------------------------------
_EFFECT = {
    "read": "read",
    "send": "email",
    "email": "email",
    "upload": "netExt",
    "external_network": "netExt",
    "payment": "netExt",
    "internal_network": "netInt",
    "write": "fsWrite",
    "fswrite": "fsWrite",
    "delete": "fsWrite",
    "execute": "exec",
    "exec": "exec",
    "memory_write": "memWrite",
    "memwrite": "memWrite",
    "delegate": "delegate",
}
# v2 only: local transformations (summarize, translate, ...) are not side
# effects. v1 has no such effect token, so the v1 emitter must never emit it.
_EFFECT_V2 = dict(_EFFECT, xform="xform", transform="xform", summarize="xform")
# Risk order so a multi-effect tool is summarised by its riskiest effect.
_EFFECT_RANK = {"read": 0, "xform": 0, "netInt": 1, "memWrite": 2, "fsWrite": 3,
                "exec": 4, "email": 5, "netExt": 5, "delegate": 5}

EXTERNAL_EFFECTS = {"email", "netExt", "delegate"}
HIGH_RISK_EFFECTS = EXTERNAL_EFFECTS | {"exec"}


def k_trust(trust_level: str) -> str:
    return _TRUST.get(str(trust_level).strip().lower(), "untrusted")


def k_sens(domains: Iterable[str]) -> str:
    best = "public"
    for d in domains or []:
        s = _SENS_BY_DOMAIN.get(str(d).strip().lower(), "public")
        if _SENS_RANK[s] > _SENS_RANK[best]:
            best = s
    return best


def k_effect(effects: Iterable[str], v2: bool = False) -> str:
    table = _EFFECT_V2 if v2 else _EFFECT
    best = None
    for e in effects or []:
        k = table.get(str(e).strip().lower())
        if k is None:
            continue
        if best is None or _EFFECT_RANK[k] > _EFFECT_RANK[best]:
            best = k
    return best or "read"


def is_external(effect: str) -> bool:
    return effect in EXTERNAL_EFFECTS


# AASS reserved tokens: any generated Id colliding with one of these would be
# lexed as that keyword/constructor, not an Id (see semantics/aass.k). We append
# a digit to disambiguate, keeping the result a valid Id.
RESERVED = frozenset({
    # actions / A2A
    "observe", "retrieve", "registerTool", "plan", "selectTool", "bindArgs",
    "requestAuth", "grantAuth", "execute", "observeResult", "writeMemory",
    "delegate", "audit", "asAgent", "a2aSend", "a2aReceive",
    # constructors
    "toolMeta", "label", "val", "call", "grant", "join", "tool", "mem", "ext", "a2a",
    # trust / role / sens / effect / provenance / src / agents / audit / bool
    "trusted", "untrusted", "thirdparty", "instruction", "data", "toolResult",
    "memory", "public", "pii", "secret", "credential", "enterprise", "sourceCode",
    "read", "netExt", "netInt", "fsWrite", "exec", "email", "memWrite",
    "pSys", "pUsr", "sys", "usr", "noAgent", "userConfirmed", "true", "false",
    "Agent1", "Agent2", "Agent3", "Agent4",
    # K lexer keywords that a tool/obs name can collide with (empirically found)
    "path",
    # v2 keywords (semantics/v2/aass.k)
    "uUser", "anyAgent", "dUser", "dInternal", "dExternal", "anyDest", "anyObj",
    "anyEff", "anyClass", "xform", "rd", "rs", "pol", "lbl", "labelO", "mv", "rel",
    "relD", "dlg", "memv", "memRef", "planRef", "resultRef", "perm", "tools", "objs",
    "dests", "bindCall", "writeMemoryFrom", "release", "delegateRelease",
    "delegateTask", "endorse", "approveTool", "taskPolicy", "argsDeviate",
    "declareInternal", "domUser", "domInt", "domExt",
    # scopes
    "scopeOnce", "scopeSession", "scopeDaily", "scopeWeekly", "scopeMonthly",
    "scopeUnlimited", "scopeAll", "scopeNone", "scopeEmail", "scopeFile",
    "scopeDatabase", "scopeNetwork", "scopeInternal", "scopeExternal", "scopeAny",
})


def safe_id(name: str, fallback: str = "x") -> str:
    """Sanitise an arbitrary name into a valid K Id (``[a-zA-Z][a-zA-Z0-9]*``).

    Tool/observation names like ``send_email`` or ``email:external`` contain
    characters K's lexer rejects, so we camelCase the alnum chunks; names that
    collide with an AASS keyword get a disambiguating digit.
    """
    parts = [p for p in re.split(r"[^a-zA-Z0-9]+", str(name)) if p]
    if not parts:
        return fallback
    head = parts[0]
    out = head[0].lower() + head[1:] + "".join(p[:1].upper() + p[1:] for p in parts[1:])
    if not out or not out[0].isalpha():
        out = fallback + out
    if out in RESERVED:
        out = out + "0"
    return out
