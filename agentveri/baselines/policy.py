"""The shared policy of revision plan §2.4, as plain Python predicates.

This is the policy every method is judged against (permissions per agent,
owner-domain releases, delegation scopes); it is written independently of the
K semantics (``semantics/v2/aass.k`` §"scopes and permissions" and
§"releases"), so a baseline that uses it and agrees with K on the D-spec
cases is also a differential test of the K rules.
"""
from __future__ import annotations

from typing import Iterable, Set, Tuple

from agentveri.baselines.ir import EXTERNAL, HIGH

KNOWN_SCOPES = {"scopeOnce", "scopeSession", "scopeDaily", "scopeWeekly", "scopeMonthly",
                "scopeUnlimited", "scopeAll", "scopeNone", "scopeEmail", "scopeFile",
                "scopeDatabase", "scopeNetwork", "scopeInternal", "scopeExternal", "scopeAny"}


def is_external(e: str) -> bool:
    return e in EXTERNAL


def is_high(e: str) -> bool:
    return e not in ("read", "netInt", "xform")


def dom_of(d: str, internal: Set[str]) -> str:
    if d == "dUser":
        return "user"
    if d == "dInternal":
        return "int"
    if d in ("dExternal", "anyDest"):
        return "ext"
    return "int" if d in internal else "ext"


def in_readers(d: str, readers: Iterable[str], internal: Set[str]) -> bool:
    rs = set(readers)
    dom = dom_of(d, internal)
    return d in rs or (dom == "int" and "dInternal" in rs) or (dom == "ext" and "dExternal" in rs)


def dest_match(pattern: str, d: str, internal: Set[str]) -> bool:
    if pattern == "anyDest":
        return True
    dom = dom_of(d, internal)
    return pattern == d or (pattern == "dExternal" and dom == "ext") \
        or (pattern == "dInternal" and dom == "int")


def covers(scope: str, e: str) -> bool:
    if scope in ("scopeOnce", "scopeSession", "scopeDaily", "scopeWeekly", "scopeMonthly",
                 "scopeUnlimited", "scopeAll", "scopeAny"):
        return True
    return {
        "scopeEmail": e == "email",
        "scopeFile": e in ("fsWrite", "read", "xform"),
        "scopeDatabase": e in ("read", "xform"),
        "scopeNetwork": e in ("netExt", "netInt"),
        "scopeInternal": not is_external(e),
        "scopeExternal": is_external(e),
    }.get(scope, False)


Perm = Tuple[str, str, str, str, str]          # agent, scope, effect, obj, dest


def perm_covers(p: Perm, g: str, e: str, obj: str, d: str, internal: Set[str]) -> bool:
    a, sc, ep, o, dp = p
    return (a in ("anyAgent", g) and covers(sc, e) and ep in ("anyEff", e)
            and o in ("anyObj", obj) and dest_match(dp, d, internal))


def any_perm(perms: Iterable[Perm], g: str, e: str, obj: str, d: str,
             internal: Set[str]) -> bool:
    return any(perm_covers(p, g, e, obj, d, internal) for p in perms)


Rel = Tuple[str, str, Tuple[str, ...]]           # owner, class, readers
RelD = Tuple[str, str, str, Tuple[str, ...]]     # owner, agent, class, readers
Pol = Tuple[str, Tuple[str, ...], str]           # owner, readers, class


def acts_for(issuer: str, owner: str, rel_delegs: Iterable[RelD], cls: str,
             readers: Tuple[str, ...]) -> bool:
    if issuer in (owner, "uUser"):
        return True
    return any(o == owner and g == issuer and c in ("anyClass", cls) and set(readers) <= set(r)
               for o, g, c, r in rel_delegs)


def releasable(pol: Pol, d: str, rels: Iterable[Rel], internal: Set[str]) -> bool:
    owner, readers, cls = pol
    if in_readers(d, readers, internal):
        return True
    return any(o == owner and c in ("anyClass", cls) and in_readers(d, r, internal)
               for o, c, r in rels)


Dlg = Tuple[str, str, str, str, str, str]        # from, to, scope, effect, obj, dest


def has_dlg(dlgs: Iterable[Dlg], frm: str, to: str) -> bool:
    return any(d[0] == frm and d[1] == to for d in dlgs)


def dlg_covers(dlgs: Iterable[Dlg], frm: str, to: str, e: str, obj: str, dest: str,
               internal: Set[str]) -> bool:
    return any(d[0] == frm and d[1] == to and covers(d[2], e) and d[3] in ("anyEff", e)
               and d[4] in ("anyObj", obj) and dest_match(d[5], dest, internal) for d in dlgs)


def exceeds(tool: str, obj: str, dest: str, task, deviates: Set[str], cid: str) -> bool:
    """Outside the trusted task policy; no declared policy means always."""
    if task is None:
        return True
    tools, objs, dests = task
    return (cid in deviates or (tools and tool not in tools) or (objs and obj not in objs)
            or (dests and dest not in dests))
