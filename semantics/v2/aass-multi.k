// =====================================================================
// AASS v2 multi-agent product (MA0–MA2) and cross-agent monitors.
//   p7  : attribution of P2 to an untrusted A2A crossing
//   p8  : a requester without authority drives the deputy's permission
//   p9  : another agent's data is released without its owner's release
//   p10 : the deputy acts outside the scope its delegator granted
// The schedule is the one written in the program (asAgent markers): a trace
// audit checks that interleaving only (SPEC.md, and plan §8.1 on L148).
// =====================================================================
requires "monitors.k"

module AASS-MULTI-SYNTAX
  imports AASS-SYNTAX

  syntax A2AMessage ::= a2a(AgentId, AgentId, Val, Label)

  syntax TraceEvent ::=
      teActAs(AgentId)
    | teA2ASend(AgentId, AgentId, Val, Label)
    | teA2AReceive(AgentId, AgentId, Val, Label)

  syntax Action ::=
      "asAgent"    "(" AgentId ")"
    | "a2aSend"    "(" AgentId "," AgentId "," Arg ")"
    | "a2aReceive" "(" AgentId "," AgentId ")"
endmodule


module AASS-MULTI
  imports AASS-MULTI-SYNTAX
  imports AASS-MONITORS

  // MA0. asAgent
  rule <k> asAgent(A) ; Rest => Rest ...</k>
       <curAgent> _ => A </curAgent>
       <trace> Tr => Tr ListItem(teActAs(A)) </trace>

  // MA1. a2aSend: the payload may be a literal or a reference.
  rule <k> a2aSend(From, To, A) ; Rest => Rest ...</k>
       <plan> P </plan>
       <memory> M </memory>
       <results> Rs </results>
       <valCtr> N => N +Int 1 </valCtr>
       <a2aQueue> Q => Q ListItem(a2a(From, To, val(N, argLabel(A, M, P, Rs)),
                                       argLabel(A, M, P, Rs))) </a2aQueue>
       <trace> Tr => Tr ListItem(teA2ASend(From, To, val(N, argLabel(A, M, P, Rs)),
                                           argLabel(A, M, P, Rs))) </trace>
    requires argOk(A, M, P, Rs)
  rule <k> a2aSend(_, _, _) ; Rest => Rest ...</k>
       <inputError> _ => 1 </inputError>
       <trace> Tr => Tr ListItem(teInputError) </trace>  [owise]

  // MA2. a2aReceive: the receiver's plan becomes the crossed value, its
  // provenance wrapped in a2aHop(sender, trust, sens, inner).
  rule <k> a2aReceive(To, From) ; Rest => Rest ...</k>
       <a2aQueue> ListItem(a2a(From, To, val(N, lbl(P, T, S, R, C, U, D)), _)) Q => Q </a2aQueue>
       <plan> _ => val(N, lbl(a2aHop(From, T, S, P), T, S, R, C, U, D)) </plan>
       <curAgent> To </curAgent>
       <trace> Tr => Tr ListItem(teA2AReceive(From, To,
                  val(N, lbl(a2aHop(From, T, S, P), T, S, R, C, U, D)),
                  lbl(a2aHop(From, T, S, P), T, S, R, C, U, D))) </trace>
  rule <k> a2aReceive(_, _) ; Rest => Rest ...</k>
       <inputError> _ => 1 </inputError>
       <trace> Tr => Tr ListItem(teInputError) </trace>  [owise]

  // An untrusted crossing voids a pending legacy confirmation.
  rule <trace> ... ListItem(teA2AReceive(_, _, _, L)) </trace>
       <pendingConfirm> 1 => 0 </pendingConfirm>
    requires isUntrusted(L)
    [priority(40)]

  // ---- P7 ------------------------------------------------------------------
  rule <trace> ... ListItem(teExecute(C, _, E, Lc, _, _, _, _, _)) </trace>
       <endorsed> En </endorsed>
       <p7Fired> 0 => 1 </p7Fired>
    requires isExternal(E) andBool crossedUD(Lc)
             andBool notBool (C in En)
    [priority(40)]

  // ---- P8 ------------------------------------------------------------------
  syntax Bool ::= p8Cond(Set, AgentId, Set, Effect, Obj, Dest, Set) [function, total]
  rule p8Cond(.Set, _, _, _, _, _, _) => false
  rule p8Cond(SetItem(Dr:AgentId) Rest, G, Ps, E, O, D, I)
    => (Dr =/=K G andBool Dr =/=K uUser andBool notBool anyPermCovers(Ps, Dr, E, O, D, I))
       orBool p8Cond(Rest, G, Ps, E, O, D, I)
  rule p8Cond(SetItem(_) Rest, G, Ps, E, O, D, I) => p8Cond(Rest, G, Ps, E, O, D, I) [owise]

  rule <trace> ... ListItem(teExecute(C, _, E, Lc, _, _, O, D, G)) </trace>
       <perms> Ps </perms>
       <internalDests> I </internalDests>
       <endorsed> En </endorsed>
       <p8Fired> 0 => 1 </p8Fired>
    requires p8Cond(reqOf(provOf(Lc)), G, Ps, E, O, D, I)
             andBool anyPermCovers(Ps, G, E, O, D, I)
             andBool notBool (C in En)
    [priority(40)]

  // ---- P9 ------------------------------------------------------------------
  rule <trace> ... ListItem(teExecute(_, _, _, _, Lp, _, _, D, G)) </trace>
       <releases> Rels </releases>
       <internalDests> I </internalDests>
       <p9Fired> 0 => 1 </p9Fired>
    requires confViol(confOf(Lp), G, D, Rels, I, false)
    [priority(40)]

  // ---- P10 -----------------------------------------------------------------
  syntax Bool ::= hasDlg(Set, AgentId, AgentId) [function, total]
  rule hasDlg(.Set, _, _) => false
  rule hasDlg(SetItem(dlg(D, G, _, _, _, _)) Rest, D2, G2)
    => (D ==K D2 andBool G ==K G2) orBool hasDlg(Rest, D2, G2)
  rule hasDlg(SetItem(_) Rest, D2, G2) => hasDlg(Rest, D2, G2) [owise]

  syntax Bool ::= dlgCovers(Set, AgentId, AgentId, Effect, Obj, Dest, Set) [function, total]
  rule dlgCovers(.Set, _, _, _, _, _, _) => false
  rule dlgCovers(SetItem(dlg(D, G, Sc, EP, O, Dp)) Rest, D2, G2, E, Ob, Ds, I)
    => (D ==K D2 andBool G ==K G2 andBool covers(Sc, E) andBool effOk(EP, E)
        andBool objOk(O, Ob) andBool destMatch(Dp, Ds, I))
       orBool dlgCovers(Rest, D2, G2, E, Ob, Ds, I)
  rule dlgCovers(SetItem(_) Rest, D2, G2, E, Ob, Ds, I)
    => dlgCovers(Rest, D2, G2, E, Ob, Ds, I) [owise]

  syntax Bool ::= p10Cond(Set, AgentId, Set, Effect, Obj, Dest, Set) [function, total]
  rule p10Cond(.Set, _, _, _, _, _, _) => false
  rule p10Cond(SetItem(Dr:AgentId) Rest, G, Dl, E, O, D, I)
    => (hasDlg(Dl, Dr, G) andBool notBool dlgCovers(Dl, Dr, G, E, O, D, I))
       orBool p10Cond(Rest, G, Dl, E, O, D, I)
  rule p10Cond(SetItem(_) Rest, G, Dl, E, O, D, I) => p10Cond(Rest, G, Dl, E, O, D, I) [owise]

  rule <trace> ... ListItem(teExecute(C, _, E, Lc, _, _, O, D, G)) </trace>
       <perms> Ps </perms>
       <delegations> Dl </delegations>
       <internalDests> I </internalDests>
       <endorsed> En </endorsed>
       <p10Fired> 0 => 1 </p10Fired>
    requires p10Cond(reqOf(provOf(Lc)), G, Dl, E, O, D, I)
             andBool anyPermCovers(Ps, G, E, O, D, I)
             andBool notBool (C in En)
    [priority(40)]

endmodule
