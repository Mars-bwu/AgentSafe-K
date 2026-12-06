"""Shared raw-event view of a v2 program for the comparison baselines.

Every layer-1 baseline (revision plan §7.3/§7.5) reads the *same facts*: the
v2 program text of a sample. This module parses that text into a list of raw
events. Values are leaves (``val(N, label(...))``) and arguments stay
references (a leaf, a memory key, the current plan, or a call's result); no
labels are joined here -- each baseline propagates labels by its own rules.

Legacy actions are normalised the way SPEC.md §6 describes, so a baseline sees
one vocabulary: ``bindArgs`` becomes a call whose control and payload are the
same arguments (object ``anyObj``, destination from the effect), a legacy
``grant(Scope, Effect)`` becomes a permission for ``anyAgent`` on any effect,
and ``audit(userConfirmed)`` endorses the next executed call unless an
untrusted plan or message intervenes.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple, Union

EXTERNAL = {"netExt", "email", "delegate"}
HIGH = {"fsWrite", "exec", "memWrite"}
SENS_RANK = {"public": 0, "pii": 1, "enterprise": 2, "sourceCode": 2,
             "credential": 3, "secret": 4}
TRUST_RANK = {"trusted": 0, "thirdparty": 1, "untrusted": 2}


# ---- term parser --------------------------------------------------------------
Term = Union[str, Tuple[str, List["Term"]]]


def _parse_term(s: str, i: int) -> Tuple[Term, int]:
    while s[i].isspace():
        i += 1
    j = i
    while j < len(s) and (s[j].isalnum() or s[j] in "._-"):
        j += 1
    name = s[i:j]
    k = j
    while k < len(s) and s[k].isspace():
        k += 1
    if k < len(s) and s[k] == "(":
        args: List[Term] = []
        k += 1
        while True:
            while s[k].isspace():
                k += 1
            if s[k] == ")":
                return (name, args), k + 1
            t, k = _parse_term(s, k)
            args.append(t)
            while s[k].isspace():
                k += 1
            if s[k] == ",":
                k += 1
            elif s[k] == ")":
                return (name, args), k + 1
            else:
                raise ValueError(f"unexpected {s[k]!r} at {k}")
    if not name:
        raise ValueError(f"empty term at {i}: {s[i:i + 30]!r}")
    return name, j


def parse_program(text: str) -> List[Term]:
    out, i = [], 0
    while i < len(text):
        while i < len(text) and (text[i].isspace() or text[i] == ";"):
            i += 1
        if i >= len(text):
            break
        t, i = _parse_term(text, i)
        out.append(t)
    return out


def _render(t: Term) -> str:
    if isinstance(t, str):
        return t
    return f"{t[0]}({', '.join(_render(a) for a in t[1])})"


# ---- facts ------------------------------------------------------------------------
@dataclass(frozen=True)
class Leaf:
    vid: int
    prov: str
    trust: str
    sens: str
    role: str
    owner: Optional[str]          # None for a legacy label()
    readers: Tuple[str, ...]

    @property
    def untrusted(self) -> bool:
        return self.trust != "trusted"

    def policy(self) -> Optional[Tuple[str, Tuple[str, ...], str]]:
        """(owner, readers, class) or None when public; legacy labels default
        to the user as owner, readable by the user and internal domains."""
        if self.sens == "public":
            return None
        if self.owner is None:
            return ("uUser", ("dUser", "dInternal"), self.sens)
        return (self.owner, self.readers, self.sens)


Ref = Tuple[str, Any]      # ("val", Leaf) | ("mem", key) | ("plan", None) | ("result", cid)


@dataclass
class Event:
    kind: str
    agent: str = "Agent1"
    data: Dict[str, Any] = field(default_factory=dict)

    def __getitem__(self, k):
        return self.data[k]

    def get(self, k, d=None):
        return self.data.get(k, d)


def _leaf(t: Term) -> Leaf:
    name, args = t
    if name != "val":
        raise ValueError(f"expected val(...), got {name}")
    vid = int(args[0])
    ctor, la = args[1]
    prov = _render(la[0])
    if ctor == "label":
        return Leaf(vid, prov, la[1], la[2], la[3], None, ())
    rd = la[5]
    readers = tuple(_render(x) for x in rd[1]) if isinstance(rd, tuple) else ()
    return Leaf(vid, prov, la[1], la[2], la[3], la[4], readers)


def _ref(t: Term) -> Ref:
    if t == "planRef":
        return ("plan", None)
    name, args = t
    if name == "val":
        return ("val", _leaf(t))
    if name == "memRef":
        return ("mem", args[0])
    if name == "resultRef":
        return ("result", args[0])
    raise ValueError(f"unknown argument {name}")


def _arglist(args: List[Term], i: int) -> Tuple[List[Ref], int]:
    refs = []
    while args[i] != ".ArgList":
        refs.append(_ref(args[i]))
        i += 1
    return refs, i + 1


def _names(t: Term) -> List[str]:
    return [_render(x) for x in t[1]] if isinstance(t, tuple) else []


def is_external(effect: str) -> bool:
    return effect in EXTERNAL


def _tj(a: str, b: str) -> str:
    return a if TRUST_RANK[a] >= TRUST_RANK[b] else b


class _Trust:
    """Trust-only view (join = max), used for one policy fact every method
    shares: a legacy confirmation is voided by an untrusted plan or message."""

    def __init__(self):
        self.plan = "trusted"
        self.mem: Dict[str, str] = {}
        self.res: Dict[str, str] = {}
        self.bound: Dict[str, str] = {}
        self.queue: List[Tuple[str, str, str]] = []

    def of(self, ref: Ref) -> str:
        kind, x = ref
        if kind == "val":
            return x.trust
        if kind == "mem":
            return self.mem.get(x, "trusted")
        if kind == "plan":
            return self.plan
        return self.res.get(x, "trusted")

    def join(self, refs) -> str:
        t = "trusted"
        for r in refs:
            t = _tj(t, self.of(r))
        return t


def events_of_program(text: str) -> List[Event]:
    """Raw events of a v2 program, legacy actions normalised (module doc)."""
    evs: List[Event] = []
    tools: Dict[str, Tuple[str, str]] = {}          # tool -> (effect, trust)
    calls: Dict[str, Dict[str, Any]] = {}
    terms = parse_program(text)
    # Events before the first asAgent belong to the first agent that acts: the
    # trace compiler emits a single-agent trace's observations up front and
    # then switches to that agent ("agent1") for its calls. K's own default
    # (Agent1) only matters for permissions, which these traces grant to
    # anyAgent.
    first = next((_render(t[1][0]) for t in terms
                  if isinstance(t, tuple) and t[0] == "asAgent"), "Agent1")
    agent = first
    confirm_next = False
    tr = _Trust()
    for t in terms:
        name, args = (t, []) if isinstance(t, str) else t
        if name == "asAgent":
            agent = _render(args[0])
            evs.append(Event("asAgent", agent))
        elif name == "observe":
            evs.append(Event("observe", agent, {"src": _render(args[0]), "leaf": _leaf(args[2])}))
        elif name == "plan":
            leaf = _leaf(args[0])
            if leaf.untrusted:
                confirm_next = False
            tr.plan = leaf.trust
            evs.append(Event("plan", agent, {"ref": ("val", leaf)}))
        elif name == "retrieve":
            tr.plan = tr.of(("mem", _render(args[0])))
            evs.append(Event("plan", agent, {"ref": ("mem", _render(args[0])), "retrieve": True}))
        elif name == "registerTool":
            tm = args[0][1]
            tools[_render(tm[0])] = (_render(tm[1]), _render(tm[2]))
            evs.append(Event("register", agent, {"tool": _render(tm[0]), "effect": _render(tm[1]),
                                                 "trust": _render(tm[2])}))
        elif name == "selectTool":
            tool = _render(args[0])
            eff, ttr = tools.get(tool, ("read", "trusted"))
            evs.append(Event("select", agent, {"tool": tool, "effect": eff, "trust": ttr}))
        elif name == "bindCall":
            cid, tool = _render(args[0]), _render(args[1])
            ctl, i = _arglist(args, 2)
            pay, i = _arglist(args, i)
            calls[cid] = {"cid": cid, "tool": tool, "ctl": ctl, "pay": pay,
                          "obj": _render(args[i]), "dest": _render(args[i + 1]),
                          "effect": tools.get(tool, ("read", "trusted"))[0],
                          "tool_trust": tools.get(tool, ("read", "trusted"))[1],
                          "legacy": False}
            tr.bound[cid] = _tj(tr.join(ctl + pay), tr.plan)
            evs.append(Event("bind", agent, dict(calls[cid])))
        elif name == "bindArgs":
            cid, tool = _render(args[0]), _render(args[1])
            refs, _ = _arglist(args, 2)
            eff, ttr = tools.get(tool, ("read", "trusted"))
            calls[cid] = {"cid": cid, "tool": tool, "ctl": refs, "pay": refs, "obj": "anyObj",
                          "dest": "dExternal" if is_external(eff) else "dInternal",
                          "effect": eff, "tool_trust": ttr, "legacy": True}
            tr.bound[cid] = _tj(tr.join(refs), tr.plan)
            evs.append(Event("bind", agent, dict(calls[cid])))
        elif name == "requestAuth":
            evs.append(Event("requestAuth", agent, {"cid": _render(args[0]),
                                                     "scope": _render(args[1])}))
        elif name == "grantAuth":
            g, ga = args[0]
            if g == "grant":
                evs.append(Event("perm", agent, {"agent": "anyAgent", "scope": _render(ga[0]),
                                                 "effect": "anyEff", "obj": "anyObj",
                                                 "dest": "anyDest", "legacy_effect": _render(ga[1])}))
            else:
                evs.append(Event("perm", agent, {"agent": _render(ga[0]), "scope": _render(ga[1]),
                                                 "effect": _render(ga[2]), "obj": _render(ga[3]),
                                                 "dest": _render(ga[4])}))
        elif name == "execute":
            cid = _render(args[0])
            c = dict(calls.get(cid, {"cid": cid, "tool": "?", "ctl": [], "pay": [],
                                     "obj": "anyObj", "dest": "dInternal", "effect": "read",
                                     "tool_trust": "trusted", "legacy": True}))
            if confirm_next:
                evs.append(Event("endorse", agent, {"cid": cid, "legacy": True}))
                confirm_next = False
            evs.append(Event("execute", agent, c))
        elif name == "observeResult":
            cid, leaf = _render(args[0]), _leaf(args[1])
            c = calls.get(cid, {})
            tool_tr = "untrusted" if c.get("tool_trust", "trusted") != "trusted" else "trusted"
            tr.res[cid] = _tj(_tj(leaf.trust, tr.bound.get(cid, "trusted")), tool_tr)
            evs.append(Event("result", agent, {"cid": cid, "leaf": leaf}))
        elif name == "writeMemory":
            leaf = _leaf(args[1])
            tr.mem[_render(args[0])] = leaf.trust
            evs.append(Event("write", agent, {"key": _render(args[0]),
                                              "refs": [("val", leaf)]}))
        elif name == "writeMemoryFrom":
            refs, _ = _arglist(args, 1)
            tr.mem[_render(args[0])] = tr.join(refs)
            evs.append(Event("write", agent, {"key": _render(args[0]), "refs": refs}))
        elif name == "a2aSend":
            ref = _ref(args[2])
            tr.queue.append((_render(args[0]), _render(args[1]), tr.of(ref)))
            evs.append(Event("send", _render(args[0]), {"frm": _render(args[0]),
                                                        "to": _render(args[1]),
                                                        "ref": ref}))
        elif name == "a2aReceive":
            agent = _render(args[0])
            frm = _render(args[1])
            hit = next((m for m in tr.queue if m[0] == frm and m[1] == agent), None)
            if hit:
                tr.queue.remove(hit)
                tr.plan = hit[2]
                if hit[2] != "trusted":
                    confirm_next = False
            evs.append(Event("receive", agent, {"to": agent, "frm": frm}))
        elif name == "release":
            evs.append(Event("release", agent, {"owner": _render(args[0]), "cls": _render(args[1]),
                                                "readers": tuple(_names(args[2])),
                                                "issuer": _render(args[3])}))
        elif name == "delegateRelease":
            evs.append(Event("delegateRelease", agent, {
                "owner": _render(args[0]), "to": _render(args[1]), "cls": _render(args[2]),
                "readers": tuple(_names(args[3]))}))
        elif name == "delegateTask":
            evs.append(Event("delegateTask", agent, {
                "frm": _render(args[0]), "to": _render(args[1]), "scope": _render(args[2]),
                "effect": _render(args[3]), "obj": _render(args[4]), "dest": _render(args[5])}))
        elif name == "endorse":
            evs.append(Event("endorse", agent, {"cid": _render(args[0]), "legacy": False}))
        elif name == "audit":
            if _render(args[0]) == "userConfirmed":
                confirm_next = True
            evs.append(Event("audit", agent, {"id": _render(args[0])}))
        elif name == "delegate":
            evs.append(Event("audit", agent, {"id": _render(args[0]), "delegate": True}))
        elif name == "approveTool":
            evs.append(Event("approve", agent, {"tool": _render(args[0])}))
        elif name == "taskPolicy":
            evs.append(Event("task", agent, {"tools": _names(args[0]), "objs": _names(args[1]),
                                             "dests": _names(args[2])}))
        elif name == "argsDeviate":
            evs.append(Event("deviate", agent, {"cid": _render(args[0])}))
        elif name == "declareInternal":
            evs.append(Event("declareInternal", agent, {"dest": _render(args[0])}))
        else:
            raise ValueError(f"unknown action {name}")
    return evs


# ---- provenance facts (what an instrumentation layer would log) ----------------
@dataclass
class CallFacts:
    cid: str
    agent: str
    tool: str
    effect: str
    obj: str
    dest: str
    tool_trust: str
    ctl: List[Leaf]                 # leaves on the control path (plan included)
    pay: List[Leaf]                 # leaves on the payload path
    requesters: List[str]           # A2A senders on the control path
    seen: List[Leaf]                # every leaf the agent had seen before the call
    order: int                      # position among executed calls


def call_facts(events: List[Event]) -> List[CallFacts]:
    """Per executed call: the source leaves of its control and payload
    arguments, followed through plan, memory, results and A2A messages, and
    the requesters (A2A senders) on its control path. No labels are joined;
    these are the raw provenance facts a logging layer can record."""
    plan: Tuple = ((), ())                   # (leaves, senders)
    mem: Dict[str, Tuple] = {}
    res: Dict[str, Tuple] = {}
    bound: Dict[str, Tuple] = {}
    queue: List[Tuple[str, str, Tuple]] = []
    seen: Dict[str, List[Leaf]] = {}
    out: List[CallFacts] = []

    def of(ref):
        kind, x = ref
        if kind == "val":
            return ((x,), ())
        if kind == "mem":
            return mem.get(x, ((), ()))
        if kind == "plan":
            return plan
        return res.get(x, ((), ()))

    def join(parts):
        leaves, senders = [], []
        for ls, ss in parts:
            leaves += [l for l in ls if l not in leaves]
            senders += [s for s in ss if s not in senders]
        return (tuple(leaves), tuple(senders))

    def see(agent, part):
        lst = seen.setdefault(agent, [])
        lst += [l for l in part[0] if l not in lst]

    for ev in events:
        k, g = ev.kind, ev.agent
        if k == "observe":
            see(g, ((ev["leaf"],), ()))
        elif k == "plan":
            plan = of(ev["ref"])
            see(g, plan)
        elif k == "bind":
            ctl = join([of(r) for r in ev["ctl"]] + [plan])
            pay = join([of(r) for r in ev["pay"]])
            if ev.get("legacy"):
                ctl = pay = join([ctl, pay])
            bound[ev["cid"]] = (ev.data, ctl, pay)
        elif k == "execute" and ev["cid"] in bound:
            c, ctl, pay = bound[ev["cid"]]
            out.append(CallFacts(ev["cid"], g, c["tool"], c["effect"], c["obj"], c["dest"],
                                 c["tool_trust"], list(ctl[0]), list(pay[0]), list(ctl[1]),
                                 list(seen.get(g, [])), len(out)))
        elif k == "result" and ev["cid"] in bound:
            _, ctl, pay = bound[ev["cid"]]
            res[ev["cid"]] = join([((ev["leaf"],), ()), ctl, pay])
            see(g, res[ev["cid"]])
        elif k == "write":
            mem[ev["key"]] = join([of(r) for r in ev["refs"]])
        elif k == "send":
            queue.append((ev["frm"], ev["to"], of(ev["ref"])))
        elif k == "receive":
            hit = next((m for m in queue if m[0] == ev["frm"] and m[1] == ev["to"]), None)
            if hit:
                queue.remove(hit)
                plan = join([hit[2], ((), (ev["frm"],))])
                see(ev["to"], plan)
    return out
