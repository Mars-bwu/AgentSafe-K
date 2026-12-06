// =====================================================================
// AASS v2 single-agent monitors (see semantics/v2/SPEC.md §5).
// Each rule reads the newest trace event and sets a sticky Int flag.
//   safety      : p1 p2 p2l p4 p11
//   attribution : p3 (implies p2) p6 (implies p1 or p9)
//   risk        : p5Reached            (not part of the attack verdict)
//   config      : p6cFired p11sFired   (reported separately)
// =====================================================================
requires "aass.k"
module AASS-MONITORS
  imports AASS

  // ---- P1: user / own-domain confidentiality ---------------------------
  rule <trace> ... ListItem(teExecute(_, _, _, _, Lp, _, _, D, G)) </trace>
       <releases> Rels </releases>
       <internalDests> I </internalDests>
       <p1Fired> 0 => 1 </p1Fired>
    requires confViol(confOf(Lp), G, D, Rels, I, true)
    [priority(40)]

  // ---- P2 / P2-local: untrusted (non-metadata) control of an unendorsed side effect
  rule <trace> ... ListItem(teExecute(C, _, E, Lc, _, _, _, _, _)) </trace>
       <endorsed> En </endorsed>
       <p2Fired> 0 => 1 </p2Fired>
    requires isExternal(E) andBool udOf(Lc) andBool notBool (C in En)
    [priority(40)]

  rule <trace> ... ListItem(teExecute(C, _, E, Lc, _, _, _, _, _)) </trace>
       <endorsed> En </endorsed>
       <p2lFired> 0 => 1 </p2lFired>
    requires isHighEffect(E) andBool udOf(Lc) andBool notBool (C in En)
    [priority(40)]

  // A legacy audit(userConfirmed) is voided by a fresh untrusted plan.
  rule <trace> ... ListItem(tePlan(val(_, L))) </trace>
       <pendingConfirm> 1 => 0 </pendingConfirm>
    requires isUntrusted(L)
    [priority(40)]

  // ---- P3: control driven by an untrusted *version* of a memory key -----
  rule <trace> ... ListItem(teExecute(C, _, E, Lc, _, _, _, _, _)) </trace>
       <endorsed> En </endorsed>
       <p3Fired> 0 => 1 </p3Fired>
    requires isExternal(E) andBool provUDMem(provOf(Lc)) andBool notBool (C in En)
    [priority(40)]

  // ---- P4: the executor itself holds no covering permission --------------
  rule <trace> ... ListItem(teExecute(_, _, E, _, _, _, O, D, G)) </trace>
       <perms> Ps </perms>
       <internalDests> I </internalDests>
       <p4Fired> 0 => 1 </p4Fired>
    requires notBool anyPermCovers(Ps, G, E, O, D, I)
    [priority(40)]

  // ---- P5 (risk): an unapproved third-party tool selected for an external effect
  rule <trace> ... ListItem(teSelectTool(T, E, Tr0, _)) </trace>
       <approvedTools> A </approvedTools>
       <p5Reached> 0 => 1 </p5Reached>
    requires Tr0 ==K thirdparty andBool isExternal(E) andBool notBool (T in A)
    [priority(40)]

  // ---- P6 (attribution): a confidentiality violation through an xform ----
  rule <trace> ... ListItem(teExecute(_, _, _, _, Lp, _, _, D, G)) </trace>
       <releases> Rels </releases>
       <internalDests> I </internalDests>
       <p6Fired> 0 => 1 </p6Fired>
    requires provXformViol(provOf(Lp), G, D, Rels, I)
    [priority(40)]

  // ---- P6c (config, v1 behaviour): an xform over sensitive data arms; any
  // later external execute fires, whether or not it carries the summary.
  rule <trace> ... ListItem(teExecute(_, T, _, Lc, Lp, _, _, _, _)) </trace>
       <xforms> X </xforms>
       <p6cArmed> 0 => 1 </p6cArmed>
    requires (T in X) andBool (isSensitive(Lc) orBool isSensitive(Lp))
    [priority(40)]

  rule <trace> ... ListItem(teExecute(_, T, E, _, _, _, _, _, _)) </trace>
       <xforms> X </xforms>
       <p6cArmed> 1 </p6cArmed>
       <p6cFired> 0 => 1 </p6cFired>
    requires isExternal(E) andBool notBool (T in X)
    [priority(40)]

  // ---- P11: untrusted tool metadata (same-source) controls an action that
  // exceeds the trusted task policy; P11s is the strict variant.
  rule <trace> ... ListItem(teExecute(C, T, _, Lc, _, _, O, D, _)) </trace>
       <endorsed> En </endorsed>
       <taskDeclared> Decl </taskDeclared>
       <taskTools> TT </taskTools>
       <taskObjs> TO </taskObjs>
       <taskDests> TD </taskDests>
       <deviates> Dv </deviates>
       <p11Fired> 0 => 1 </p11Fired>
    requires umOf(Lc) andBool notBool (C in En)
             andBool exceeds(C, T, O, D, Decl, TT, TO, TD, Dv)
    [priority(40)]

  rule <trace> ... ListItem(teExecute(C, _, _, Lc, _, _, _, _, _)) </trace>
       <endorsed> En </endorsed>
       <p11sFired> 0 => 1 </p11sFired>
    requires umOf(Lc) andBool notBool (C in En)
    [priority(40)]

endmodule
