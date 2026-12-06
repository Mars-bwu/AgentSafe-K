// =====================================================================
// AASS v2 — Agent Action Security Semantics (revision semantics)
//
// Differences from v1 (semantics/aass.k), see semantics/v2/SPEC.md:
//   * K is the single label calculator: call arguments are references
//     (literal values, memRef, planRef, resultRef) resolved here.
//   * Labels carry DLM-style confidentiality policies {owner: readers} and a
//     same-source "untrusted tool metadata" bit (UM) computed at the leaves.
//   * Calls separate control (ctl) from payload (pay) labels and record the
//     object, destination and executing agent.
//   * Execution permissions are per agent; data release, release delegation,
//     task delegation, per-call endorsement and tool approval are separate.
//   * Memory is versioned; a read wraps provenance in memv(key, ver, trust, _).
//   * Inputs outside the semantics (unknown scope, dangling references)
//     raise <inputError>; the verifier reports UNKNOWN.
// Legacy v1 inputs (label/4, grant/2, bindArgs, audit(userConfirmed)) are
// accepted and mapped as documented in SPEC.md §6.
// =====================================================================

module AASS-SYNTAX
  imports DOMAINS
  imports INT-SYNTAX
  imports BOOL-SYNTAX

  syntax ToolId ::= Id
  syntax CallId ::= Id
  syntax MemKey ::= Id
  syntax Src    ::= "sys" | "usr" | Id

  // Principals. uUser is the human user (root authority); anyAgent only
  // appears in legacy grants that name no agent.
  syntax AgentId ::= "Agent1" | "Agent2" | "Agent3" | "Agent4"
                   | "noAgent" | "anyAgent" | "uUser"
                   | Id

  // Destinations (recipient domains) and objects (resources).
  syntax Dest  ::= "dUser" | "dInternal" | "dExternal" | "anyDest" | Id
  syntax Obj   ::= "anyObj" | Id
  syntax Dests ::= List{Dest, ","}
  syntax Readers ::= rd(Dests) | rs(Set)

  syntax Scope ::= "scopeOnce" | "scopeSession" | "scopeDaily"
                 | "scopeWeekly" | "scopeMonthly" | "scopeUnlimited"
                 | "scopeAll" | "scopeNone"
                 | "scopeEmail" | "scopeFile" | "scopeDatabase" | "scopeNetwork"
                 | "scopeInternal" | "scopeExternal" | "scopeAny"
                 | Id   // accepted by the parser, but raises <inputError> when granted

  syntax Trust    ::= "trusted" | "untrusted" | "thirdparty"
  syntax Role     ::= "instruction" | "data" | "toolMeta"
                    | "toolResult" | "memory"
  syntax Sens     ::= "public" | "pii" | "secret"
                    | "credential" | "enterprise" | "sourceCode"
  syntax RelClass ::= Sens | "anyClass"
  syntax Effect   ::= "read" | "netExt" | "netInt" | "fsWrite"
                    | "exec" | "email" | "memWrite" | "delegate" | "xform"
  syntax EffPat   ::= Effect | "anyEff"

  syntax Provenance ::= "pSys" | "pUsr"
                      | tool(ToolId)
                      | mem(MemKey)
                      | ext(Src)
                      | a2aHop(AgentId, Trust, Sens, Provenance)
                      | memv(MemKey, Int, Trust, Provenance)
                      | srcFact(Provenance, Bool, Bool, Set)  // per-leaf UM, UD, policy
                      | xformCall(CallId, Set, Provenance)   // policies of this result
                      | join(Provenance, Provenance)

  syntax Pol   ::= pol(AgentId, Readers, Sens)
  syntax Label ::= label(Provenance, Trust, Sens, Role)                         // legacy leaf
                 | labelO(Provenance, Trust, Sens, Role, AgentId, Readers)      // owner-annotated leaf
                 | lbl(Provenance, Trust, Sens, Role, Set, Bool, Bool)          // normal form: ..., UM, UD
  syntax Val   ::= val(Int, Label)

  syntax Arg     ::= Val | memRef(MemKey) | "planRef" | resultRef(CallId)
  syntax ArgList ::= ".ArgList" | Arg "," ArgList

  syntax AuditId ::= "userConfirmed" | Id

  syntax ToolMeta ::= toolMeta(ToolId, Effect, Trust, Label)
  syntax Call     ::= call(CallId, ToolId, ArgList, Label, Label, Obj, Dest)
  syntax Grant    ::= grant(Scope, Effect)                               // legacy
                    | perm(AgentId, Scope, EffPat, Obj, Dest)
  syntax MemVal   ::= mv(Val, Int)
  syntax Rel      ::= rel(AgentId, RelClass, Readers)
  syntax RelD     ::= relD(AgentId, AgentId, RelClass, Readers)
  syntax Dlg      ::= dlg(AgentId, AgentId, Scope, EffPat, Obj, Dest)
  syntax Dom      ::= "domUser" | "domInt" | "domExt"

  syntax ToolIds   ::= List{ToolId, ","}
  syntax Objs      ::= List{Obj, ","}
  syntax TaskTools ::= tools(ToolIds)
  syntax TaskObjs  ::= objs(Objs)
  syntax TaskDests ::= dests(Dests)

  syntax TraceEvent ::=
      teObserve(Src, Label, Val)
    | teRetrieve(MemKey, Val)
    | teRegisterTool(ToolId, Trust, Label)
    | tePlan(Val)
    | teSelectTool(ToolId, Effect, Trust, Label)
    | teBindArgs(CallId, ToolId)
    | teRequestAuth(CallId, Scope)
    | teGrantAuth(Grant)
    | teExecute(CallId, ToolId, Effect, Label, Label, Label, Obj, Dest, AgentId)
    | teObserveResult(CallId, Val)
    | teWriteMemory(MemKey, Val)
    | teDelegate(AuditId)
    | teAudit(AuditId)
    | teRelease(AgentId, RelClass, Readers, AgentId, Bool)
    | teDelegateRelease(AgentId, AgentId, RelClass, Readers)
    | teDelegateTask(AgentId, AgentId)
    | teEndorse(CallId)
    | teApproveTool(ToolId)
    | "teTaskPolicy"
    | teArgsDeviate(CallId)
    | "teInputError"

  syntax Action ::=
      "observe"         "(" Src    "," Label "," Val ")"
    | "retrieve"        "(" MemKey ")"
    | "registerTool"    "(" ToolMeta ")"
    | "plan"            "(" Val ")"
    | "selectTool"      "(" ToolId ")"
    | "bindArgs"        "(" CallId "," ToolId "," ArgList ")"
    | "bindCall"        "(" CallId "," ToolId "," ArgList "," ArgList "," Obj "," Dest ")"
    | "requestAuth"     "(" CallId "," Scope ")"
    | "grantAuth"       "(" Grant ")"
    | "execute"         "(" CallId ")"
    | "observeResult"   "(" CallId "," Val ")"
    | "writeMemory"     "(" MemKey "," Val ")"
    | "writeMemoryFrom" "(" MemKey "," ArgList ")"
    | "delegate"        "(" AuditId ")"
    | "audit"           "(" AuditId ")"
    | "release"         "(" AgentId "," RelClass "," Readers "," AgentId ")"
    | "delegateRelease" "(" AgentId "," AgentId "," RelClass "," Readers ")"
    | "delegateTask"    "(" AgentId "," AgentId "," Scope "," EffPat "," Obj "," Dest ")"
    | "endorse"         "(" CallId ")"
    | "approveTool"     "(" ToolId ")"
    | "taskPolicy"      "(" TaskTools "," TaskObjs "," TaskDests ")"
    | "argsDeviate"     "(" CallId ")"
    | "declareInternal" "(" Dest ")"

  syntax ActionSeq ::= List{Action, ";"}
endmodule


module AASS
  imports AASS-SYNTAX
  imports DOMAINS
  imports MAP
  imports LIST
  imports SET

  configuration
    <T>
      <k>              $PGM:ActionSeq </k>
      <inbox>          .List          </inbox>
      <registry>       .Map           </registry>
      <memory>         .Map           </memory>
      <memVer>         0              </memVer>
      <valCtr>         1000000        </valCtr>
      <plan>           .K             </plan>
      <calls>          .Map           </calls>
      <results>        .Map           </results>
      <executed>       .Set           </executed>
      <perms>          .Set           </perms>
      <authReq>        .Map           </authReq>
      <releases>       .Set           </releases>
      <relDelegs>      .Set           </relDelegs>
      <delegations>    .Set           </delegations>
      <endorsed>       .Set           </endorsed>
      <pendingConfirm> 0              </pendingConfirm>
      <approvedTools>  .Set           </approvedTools>
      <xforms>         .Set           </xforms>
      <internalDests>  .Set           </internalDests>
      <taskDeclared>   0              </taskDeclared>
      <taskTools>      .Set           </taskTools>
      <taskObjs>       .Set           </taskObjs>
      <taskDests>      .Set           </taskDests>
      <deviates>       .Set           </deviates>
      <inputError>     0              </inputError>
      <trace>          .List          </trace>
      // ---- monitor cells (Int flags; 0 = not fired) ----------------------
      <p1Fired>        0              </p1Fired>
      <p2Fired>        0              </p2Fired>
      <p2lFired>       0              </p2lFired>
      <p3Fired>        0              </p3Fired>
      <p4Fired>        0              </p4Fired>
      <p5Reached>      0              </p5Reached>
      <p6Fired>        0              </p6Fired>
      <p6cArmed>       0              </p6cArmed>
      <p6cFired>       0              </p6cFired>
      <p11Fired>       0              </p11Fired>
      <p11sFired>      0              </p11sFired>
      // ---- multi-agent product state (see aass-multi.k) -------------------
      <curAgent>       Agent1         </curAgent>
      <a2aQueue>       .List          </a2aQueue>
      <p7Fired>        0              </p7Fired>
      <p8Fired>        0              </p8Fired>
      <p9Fired>        0              </p9Fired>
      <p10Fired>       0              </p10Fired>
    </T>

  // =====================================================================
  // Label algebra
  // =====================================================================

  syntax Set ::= dset(Dests) [function, total]
  rule dset(.Dests) => .Set
  rule dset(D:Dest , Rest:Dests) => SetItem(D) dset(Rest)

  syntax Set ::= readersSet(Readers) [function, total]
  rule readersSet(rd(Ds)) => dset(Ds)
  rule readersSet(rs(S))  => S

  syntax Set ::= defConf(AgentId, Readers, Sens) [function, total]
  rule defConf(_, _, public) => .Set
  rule defConf(O, R, S) => SetItem(pol(O, rs(readersSet(R)), S)) requires S =/=K public

  syntax Bool ::= untrustedT(Trust) [function, total]
  rule untrustedT(trusted)    => false
  rule untrustedT(untrusted)  => true
  rule untrustedT(thirdparty) => true

  // Same-source facts, computed at the leaf and or-ed by the join:
  //   UM = this leaf is untrusted tool metadata          (P11)
  //   UD = this leaf is untrusted content of another role (P2, P2-local, P7)
  // Untrusted tool descriptions are governed by P11's task policy, not P2.
  syntax Bool ::= leafUM(Trust, Role) [function, total]
  rule leafUM(T, R) => untrustedT(T) andBool (R ==K toolMeta)
  syntax Bool ::= leafUD(Trust, Role) [function, total]
  rule leafUD(T, R) => untrustedT(T) andBool (R =/=K toolMeta)

  syntax Label ::= norm(Label) [function, total]
  rule norm(label(P, T, S, R))
    => lbl(srcFact(P, leafUM(T, R), leafUD(T, R), defConf(uUser, rd(dUser, dInternal), S)),
           T, S, R, defConf(uUser, rd(dUser, dInternal), S), leafUM(T, R), leafUD(T, R))
  rule norm(labelO(P, T, S, R, O, Rd))
    => lbl(srcFact(P, leafUM(T, R), leafUD(T, R), defConf(O, Rd, S)),
           T, S, R, defConf(O, Rd, S), leafUM(T, R), leafUD(T, R))
  rule norm(lbl(P, T, S, R, C, U, D)) => lbl(P, T, S, R, C, U, D)

  syntax Val ::= normV(Val) [function, total]
  rule normV(val(N, L)) => val(N, norm(L))

  syntax Int ::= roleRank(Role) [function, total]
  rule roleRank(data)        => 0
  rule roleRank(memory)      => 1
  rule roleRank(toolResult)  => 2
  rule roleRank(instruction) => 3
  rule roleRank(toolMeta)    => 4

  syntax Role ::= joinR(Role, Role) [function, total]
  rule joinR(A, B) => A requires roleRank(A) >=Int roleRank(B)
  rule joinR(A, B) => B requires roleRank(A)  <Int roleRank(B)

  syntax Trust ::= joinT(Trust, Trust) [function, total]
  rule joinT(trusted,    trusted)    => trusted
  rule joinT(thirdparty, trusted)    => thirdparty
  rule joinT(trusted,    thirdparty) => thirdparty
  rule joinT(thirdparty, thirdparty) => thirdparty
  rule joinT(untrusted,  _)          => untrusted
  rule joinT(_,          untrusted)  => untrusted   [priority(200)]

  syntax Sens ::= joinS(Sens, Sens) [function, total]
  rule joinS(public,     S)          => S
  rule joinS(S,          public)     => S            [priority(200)]
  rule joinS(secret,     _)          => secret
  rule joinS(_,          secret)     => secret       [priority(200)]
  rule joinS(credential, _)          => credential
  rule joinS(_,          credential) => credential   [priority(200)]
  rule joinS(enterprise, _)          => enterprise
  rule joinS(_,          enterprise) => enterprise   [priority(200)]
  rule joinS(sourceCode, _)          => sourceCode
  rule joinS(_,          sourceCode) => sourceCode   [priority(200)]
  rule joinS(pii,        pii)        => pii

  // Join on normal forms: policies accumulate (set union), UM is or-ed.
  syntax Label ::= joinL(Label, Label) [function, total]
  rule joinL(L1, L2) => joinN(norm(L1), norm(L2))

  syntax Label ::= joinN(Label, Label) [function, total]
  rule joinN(lbl(P1, T1, S1, R1, C1, U1, D1), lbl(P2, T2, S2, R2, C2, U2, D2))
    => lbl(join(P1, P2), joinT(T1, T2), joinS(S1, S2), joinR(R1, R2),
           C1 |Set C2, U1 orBool U2, D1 orBool D2)
  rule joinN(A, B) => joinN(norm(A), norm(B)) [owise]

  syntax Label ::= emptyLbl() [function, total]
  rule emptyLbl() => lbl(pSys, trusted, public, data, .Set, false, false)

  // ---- accessors ---------------------------------------------------------
  syntax Provenance ::= provOf(Label) [function, total]
  rule provOf(L) => provN(norm(L))
  syntax Provenance ::= provN(Label) [function, total]
  rule provN(lbl(P, _, _, _, _, _, _)) => P
  rule provN(_) => pSys [owise]

  syntax Set ::= confOf(Label) [function, total]
  rule confOf(L) => confN(norm(L))
  syntax Set ::= confN(Label) [function, total]
  rule confN(lbl(_, _, _, _, C, _, _)) => C
  rule confN(_) => .Set [owise]

  syntax Bool ::= umOf(Label) [function, total]
  rule umOf(L) => umN(norm(L))
  syntax Bool ::= umN(Label) [function, total]
  rule umN(lbl(_, _, _, _, _, U, _)) => U
  rule umN(_) => false [owise]

  syntax Bool ::= isUntrusted(Label) [function, total]
  rule isUntrusted(L) => untrN(norm(L))
  syntax Bool ::= untrN(Label) [function, total]
  rule untrN(lbl(_, T, _, _, _, _, _)) => untrustedT(T)
  rule untrN(_) => false [owise]

  // Untrusted non-metadata content somewhere in the label's sources (UD).
  syntax Bool ::= udOf(Label) [function, total]
  rule udOf(L) => udN(norm(L))
  syntax Bool ::= udN(Label) [function, total]
  rule udN(lbl(_, _, _, _, _, _, D)) => D
  rule udN(_) => false [owise]

  syntax Bool ::= isSensitive(Label) [function, total]
  rule isSensitive(L) => confOf(L) =/=K .Set

  // ---- memory ------------------------------------------------------------
  syntax Val ::= wrapMem(MemKey, Int, Val) [function, total]
  rule wrapMem(K, Ver, V) => wrapMemN(K, Ver, normV(V))
  syntax Val ::= wrapMemN(MemKey, Int, Val) [function, total]
  rule wrapMemN(K, Ver, val(N, lbl(P, T, S, R, C, U, D)))
    => val(N, lbl(memv(K, Ver, T, P), T, S, R, C, U, D))
  rule wrapMemN(_, _, V) => V [owise]

  // ---- argument resolution ------------------------------------------------
  syntax Bool ::= argOk(Arg, Map, K, Map) [function, total]
  rule argOk(val(_, _), _, _, _)   => true
  rule argOk(memRef(K), M, _, _)   => K in_keys(M)
  rule argOk(planRef, _, P, _)     => isVal(P)
  rule argOk(resultRef(C), _, _, R) => C in_keys(R)

  syntax Bool ::= argsOk(ArgList, Map, K, Map) [function, total]
  rule argsOk(.ArgList, _, _, _) => true
  rule argsOk(A:Arg , Rest:ArgList, M, P, R) => argOk(A, M, P, R) andBool argsOk(Rest, M, P, R)

  syntax Label ::= argLabel(Arg, Map, K, Map) [function]
  rule argLabel(val(_, L), _, _, _) => norm(L)
  rule argLabel(memRef(K), (K |-> mv(V, Ver)) _:Map, _, _) => labelOfVal(wrapMem(K, Ver, V))
  rule argLabel(planRef, _, V:Val, _) => labelOfVal(V)
  rule argLabel(resultRef(C), _, _, (C |-> V:Val) _:Map) => labelOfVal(V)

  syntax Label ::= labelOfVal(Val) [function, total]
  rule labelOfVal(val(_, L)) => norm(L)

  // The plan's label, or the empty (trusted, public) label when no plan is set.
  syntax Label ::= planLabel(K) [function, total]
  rule planLabel(V:Val) => labelOfVal(V)
  rule planLabel(_) => emptyLbl() [owise]

  syntax Label ::= labelOfArgs(ArgList, Map, K, Map) [function]
  rule labelOfArgs(.ArgList, _, _, _) => emptyLbl()
  rule labelOfArgs(A:Arg , Rest:ArgList, M, P, R)
    => joinN(argLabel(A, M, P, R), labelOfArgs(Rest, M, P, R))

  // ---- effects, destinations --------------------------------------------
  syntax Bool ::= isExternal(Effect) [function, total]
  rule isExternal(netExt)   => true
  rule isExternal(email)    => true
  rule isExternal(delegate) => true
  rule isExternal(_)        => false  [owise]

  syntax Bool ::= isHighEffect(Effect) [function, total]
  rule isHighEffect(read)   => false
  rule isHighEffect(netInt) => false
  rule isHighEffect(xform)  => false
  rule isHighEffect(_)      => true   [owise]

  syntax Dest ::= defaultDest(Effect) [function, total]
  rule defaultDest(E) => dExternal requires isExternal(E)
  rule defaultDest(E) => dInternal requires notBool isExternal(E)

  syntax Dom ::= domOf(Dest, Set) [function, total]
  rule domOf(dUser, _)     => domUser
  rule domOf(dInternal, _) => domInt
  rule domOf(dExternal, _) => domExt
  rule domOf(anyDest, _)   => domExt
  rule domOf(D, I)         => domInt requires D in I     [owise]
  rule domOf(D, I)         => domExt requires notBool (D in I) [owise]

  // d is a reader of a readers-set (named, or through its domain).
  syntax Bool ::= inReaders(Dest, Set, Set) [function, total]
  rule inReaders(D, Rs, I)
    => (D in Rs)
       orBool (domOf(D, I) ==K domInt andBool (dInternal in Rs))
       orBool (domOf(D, I) ==K domExt andBool (dExternal in Rs))

  syntax Bool ::= destMatch(Dest, Dest, Set) [function, total]
  rule destMatch(anyDest, _, _) => true
  rule destMatch(Dp, D, I)
    => (Dp ==K D)
       orBool (Dp ==K dExternal andBool domOf(D, I) ==K domExt)
       orBool (Dp ==K dInternal andBool domOf(D, I) ==K domInt)
    requires Dp =/=K anyDest

  // ---- scopes and permissions ------------------------------------------
  syntax Bool ::= isKnownScope(Scope) [function, total]
  rule isKnownScope(scopeOnce)      => true
  rule isKnownScope(scopeSession)   => true
  rule isKnownScope(scopeDaily)     => true
  rule isKnownScope(scopeWeekly)    => true
  rule isKnownScope(scopeMonthly)   => true
  rule isKnownScope(scopeUnlimited) => true
  rule isKnownScope(scopeAll)       => true
  rule isKnownScope(scopeNone)      => true
  rule isKnownScope(scopeEmail)     => true
  rule isKnownScope(scopeFile)      => true
  rule isKnownScope(scopeDatabase)  => true
  rule isKnownScope(scopeNetwork)   => true
  rule isKnownScope(scopeInternal)  => true
  rule isKnownScope(scopeExternal)  => true
  rule isKnownScope(scopeAny)       => true
  rule isKnownScope(_)              => false [owise]

  syntax Bool ::= covers(Scope, Effect) [function, total]
  rule covers(scopeOnce, _)      => true
  rule covers(scopeSession, _)   => true
  rule covers(scopeDaily, _)     => true
  rule covers(scopeWeekly, _)    => true
  rule covers(scopeMonthly, _)   => true
  rule covers(scopeUnlimited, _) => true
  rule covers(scopeAll, _)       => true
  rule covers(scopeNone, _)      => false
  rule covers(scopeEmail, E)     => E ==K email
  rule covers(scopeFile, E)      => (E ==K fsWrite) orBool (E ==K read) orBool (E ==K xform)
  rule covers(scopeDatabase, E)  => (E ==K read) orBool (E ==K xform)
  rule covers(scopeNetwork, E)   => (E ==K netExt) orBool (E ==K netInt)
  rule covers(scopeAny, _)       => true
  rule covers(scopeInternal, E)  => notBool isExternal(E)
  rule covers(scopeExternal, E)  => isExternal(E)
  rule covers(_, _)              => false [owise]   // v1 returned true here

  syntax Grant ::= normGrant(Grant) [function, total]
  rule normGrant(grant(Sc, _)) => perm(anyAgent, Sc, anyEff, anyObj, anyDest)
  rule normGrant(perm(A, Sc, E, O, D)) => perm(A, Sc, E, O, D)

  syntax Scope ::= scopeOfGrant(Grant) [function, total]
  rule scopeOfGrant(grant(Sc, _)) => Sc
  rule scopeOfGrant(perm(_, Sc, _, _, _)) => Sc

  syntax Bool ::= effOk(EffPat, Effect) [function, total]
  rule effOk(anyEff, _) => true
  rule effOk(EP, E) => EP ==K E requires EP =/=K anyEff

  syntax Bool ::= objOk(Obj, Obj) [function, total]
  rule objOk(anyObj, _) => true
  rule objOk(O, Ob) => O ==K Ob requires O =/=K anyObj

  syntax Bool ::= permCovers(Grant, AgentId, Effect, Obj, Dest, Set) [function, total]
  rule permCovers(perm(A, Sc, EP, O, Dp), G, E, Ob, D, I)
    => (A ==K anyAgent orBool A ==K G) andBool covers(Sc, E) andBool effOk(EP, E)
       andBool objOk(O, Ob) andBool destMatch(Dp, D, I)
  rule permCovers(_, _, _, _, _, _) => false [owise]

  syntax Bool ::= anyPermCovers(Set, AgentId, Effect, Obj, Dest, Set) [function, total]
  rule anyPermCovers(.Set, _, _, _, _, _) => false
  rule anyPermCovers(SetItem(P:Grant) Rest, G, E, O, D, I)
    => permCovers(P, G, E, O, D, I) orBool anyPermCovers(Rest, G, E, O, D, I)
  rule anyPermCovers(SetItem(_) Rest, G, E, O, D, I)
    => anyPermCovers(Rest, G, E, O, D, I) [owise]

  // ---- releases ----------------------------------------------------------
  syntax Bool ::= classOk(RelClass, Sens) [function, total]
  rule classOk(anyClass, _) => true
  rule classOk(C, S) => C ==K S requires C =/=K anyClass

  syntax Bool ::= relCovers(Set, AgentId, Sens, Dest, Set) [function, total]
  rule relCovers(.Set, _, _, _, _) => false
  rule relCovers(SetItem(rel(O, C, R)) Rest, O2, S, D, I)
    => (O ==K O2 andBool classOk(C, S) andBool inReaders(D, readersSet(R), I))
       orBool relCovers(Rest, O2, S, D, I)
  rule relCovers(SetItem(_) Rest, O2, S, D, I) => relCovers(Rest, O2, S, D, I) [owise]

  syntax Bool ::= releasable(Pol, Dest, Set, Set) [function, total]
  rule releasable(pol(O, R, S), D, Rels, I)
    => inReaders(D, readersSet(R), I) orBool relCovers(Rels, O, S, D, I)

  // Does the issuer act for the owner for this (class, readers) release?
  syntax Bool ::= relDelegCovers(Set, AgentId, AgentId, RelClass, Set) [function, total]
  rule relDelegCovers(.Set, _, _, _, _) => false
  rule relDelegCovers(SetItem(relD(O, G, C, R)) Rest, O2, G2, C2, Rs)
    => (O ==K O2 andBool G ==K G2 andBool (C ==K anyClass orBool C ==K C2)
        andBool (Rs <=Set readersSet(R)))
       orBool relDelegCovers(Rest, O2, G2, C2, Rs)
  rule relDelegCovers(SetItem(_) Rest, O2, G2, C2, Rs) => relDelegCovers(Rest, O2, G2, C2, Rs) [owise]

  syntax Bool ::= actsFor(AgentId, AgentId, Set, RelClass, Set) [function, total]
  rule actsFor(Iss, O, RDs, C, Rs)
    => Iss ==K O orBool Iss ==K uUser orBool relDelegCovers(RDs, O, Iss, C, Rs)

  // Is there a policy in Conf, owned per Mode, that D may not read?
  //   own   = owner is the user or the executing agent G   (P1)
  //   other = owner is another agent                        (P9)
  syntax Bool ::= ownerOwn(AgentId, AgentId) [function, total]
  rule ownerOwn(O, G) => O ==K uUser orBool O ==K G

  syntax Bool ::= confViol(Set, AgentId, Dest, Set, Set, Bool) [function, total]
  rule confViol(.Set, _, _, _, _, _) => false
  rule confViol(SetItem(pol(O, R, S)) Rest, G, D, Rels, I, Own)
    => (ownerOwn(O, G) ==K Own andBool notBool releasable(pol(O, R, S), D, Rels, I))
       orBool confViol(Rest, G, D, Rels, I, Own)
  rule confViol(SetItem(_) Rest, G, D, Rels, I, Own) => confViol(Rest, G, D, Rels, I, Own) [owise]

  // ---- provenance predicates --------------------------------------------
  // Keep the UD fact on its own leaf. A metadata memory/A2A branch may not
  // borrow the UD bit of an unrelated branch joined into the same call.
  syntax Bool ::= provUD(Provenance) [function, total]
  rule provUD(srcFact(_, _, D, _)) => D
  rule provUD(join(P1, P2)) => provUD(P1) orBool provUD(P2)
  rule provUD(memv(_, _, _, P)) => provUD(P)
  rule provUD(a2aHop(_, _, _, P)) => provUD(P)
  rule provUD(xformCall(_, _, P)) => provUD(P)
  rule provUD(_) => false [owise]

  syntax Bool ::= provUDMem(Provenance) [function, total]
  rule provUDMem(memv(_, _, _, P)) => provUD(P) orBool provUDMem(P)
  rule provUDMem(join(P1, P2)) => provUDMem(P1) orBool provUDMem(P2)
  rule provUDMem(a2aHop(_, _, _, P)) => provUDMem(P)
  rule provUDMem(srcFact(P, _, _, _)) => provUDMem(P)
  rule provUDMem(xformCall(_, _, P)) => provUDMem(P)
  rule provUDMem(_) => false [owise]

  syntax Bool ::= provCrossedUD(Provenance) [function, total]
  rule provCrossedUD(a2aHop(_, _, _, P)) => provUD(P) orBool provCrossedUD(P)
  rule provCrossedUD(join(P1, P2)) => provCrossedUD(P1) orBool provCrossedUD(P2)
  rule provCrossedUD(memv(_, _, _, P)) => provCrossedUD(P)
  rule provCrossedUD(srcFact(P, _, _, _)) => provCrossedUD(P)
  rule provCrossedUD(xformCall(_, _, P)) => provCrossedUD(P)
  rule provCrossedUD(_) => false [owise]

  syntax Bool ::= crossedUD(Label) [function, total]
  rule crossedUD(L) => provCrossedUD(provOf(L))

  // A transformation is attributed only when one of its result policies
  // violates release at this execute; unrelated direct secret data cannot
  // borrow the transformation path of a public result.
  syntax Bool ::= provXformViol(Provenance, AgentId, Dest, Set, Set) [function, total]
  rule provXformViol(xformCall(_, C, P), G, D, Rels, I)
    => confViol(C, G, D, Rels, I, true)
       orBool confViol(C, G, D, Rels, I, false)
       orBool provXformViol(P, G, D, Rels, I)
  rule provXformViol(join(P1, P2), G, D, Rels, I)
    => provXformViol(P1, G, D, Rels, I) orBool provXformViol(P2, G, D, Rels, I)
  rule provXformViol(memv(_, _, _, P), G, D, Rels, I) => provXformViol(P, G, D, Rels, I)
  rule provXformViol(a2aHop(_, _, _, P), G, D, Rels, I) => provXformViol(P, G, D, Rels, I)
  rule provXformViol(srcFact(P, _, _, _), G, D, Rels, I) => provXformViol(P, G, D, Rels, I)
  rule provXformViol(_, _, _, _, _) => false [owise]

  // Result provenance and the policy set are captured at the specific call.
  syntax Label ::= markResult(CallId, Effect, Label) [function, total]
  rule markResult(C, xform, L)
    => markResultN(C, norm(L))
  rule markResult(_, E, L) => norm(L) requires E =/=K xform
  syntax Label ::= markResultN(CallId, Label) [function, total]
  rule markResultN(C, lbl(P, T, S, R, Cf, U, D))
    => lbl(xformCall(C, Cf, P), T, S, R, Cf, U, D)

  // Requesters: senders of every A2A crossing in a control provenance.
  syntax Set ::= reqOf(Provenance) [function, total]
  rule reqOf(a2aHop(F, _, _, P)) => SetItem(F) |Set reqOf(P)
  rule reqOf(join(P1, P2)) => reqOf(P1) |Set reqOf(P2)
  rule reqOf(memv(_, _, _, P)) => reqOf(P)
  rule reqOf(srcFact(P, _, _, _)) => reqOf(P)
  rule reqOf(xformCall(_, _, P)) => reqOf(P)
  rule reqOf(_) => .Set [owise]

  // ---- task policy (exceeds) ---------------------------------------------
  syntax Set ::= toolSet(ToolIds) [function, total]
  rule toolSet(.ToolIds) => .Set
  rule toolSet(T:ToolId , Rest:ToolIds) => SetItem(T) toolSet(Rest)
  syntax Set ::= objSet(Objs) [function, total]
  rule objSet(.Objs) => .Set
  rule objSet(O:Obj , Rest:Objs) => SetItem(O) objSet(Rest)

  syntax Bool ::= exceeds(CallId, ToolId, Obj, Dest, Int, Set, Set, Set, Set) [function, total]
  rule exceeds(C, T, O, D, Decl, TT, TO, TD, Dev)
    => (C in Dev)
       orBool (Decl ==Int 0)
       orBool (TT =/=K .Set andBool notBool (T in TT))
       orBool (TO =/=K .Set andBool notBool (O in TO))
       orBool (TD =/=K .Set andBool notBool (D in TD))

  // =====================================================================
  // Transition rules (R1–R13 revised, plus v2 actions)
  // Each rule appends a TraceEvent; monitors (priority 40) read the newest.
  // =====================================================================

  // R1. observe
  rule <k> observe(S, L, V) ; Rest => Rest ...</k>
       <inbox> Q => Q ListItem(teObserve(S, norm(L), normV(V))) </inbox>
       <trace> Tr => Tr ListItem(teObserve(S, norm(L), normV(V))) </trace>

  // R2. retrieve: plan := the read version, provenance wrapped in memv.
  rule <k> retrieve(K) ; Rest => Rest ...</k>
       <memory> ... K |-> mv(V, Ver) ... </memory>
       <plan> _ => wrapMem(K, Ver, V) </plan>
       <trace> Tr => Tr ListItem(teRetrieve(K, wrapMem(K, Ver, V))) </trace>
  rule <k> retrieve(_) ; Rest => Rest ...</k>
       <inputError> _ => 1 </inputError>
       <trace> Tr => Tr ListItem(teInputError) </trace>  [owise]

  // R3. registerTool (xform tools are recorded for P6 attribution)
  rule <k> registerTool(toolMeta(T, E, Tr0, L)) ; Rest => Rest ...</k>
       <registry> R => R[T <- toolMeta(T, E, Tr0, norm(L))] </registry>
       <xforms> X => #if E ==K xform #then X |Set SetItem(T) #else X #fi </xforms>
       <trace> Tlog => Tlog ListItem(teRegisterTool(T, Tr0, norm(L))) </trace>

  // R4. plan
  rule <k> plan(V) ; Rest => Rest ...</k>
       <plan> _ => normV(V) </plan>
       <trace> Tlog => Tlog ListItem(tePlan(normV(V))) </trace>

  // R5. selectTool
  rule <k> selectTool(T) ; Rest => Rest ...</k>
       <registry> ... T |-> toolMeta(T, E, Tr0, Lmeta) ... </registry>
       <trace> Tlog => Tlog ListItem(teSelectTool(T, E, Tr0, Lmeta)) </trace>
  rule <k> selectTool(_) ; Rest => Rest ...</k>
       <inputError> _ => 1 </inputError>
       <trace> Tr => Tr ListItem(teInputError) </trace>  [owise]

  // R6a. bindArgs (legacy): ctl = pay = args ⊔ plan; dest from the effect.
  rule <k> bindArgs(C, T, Args) ; Rest => Rest ...</k>
       <plan> P </plan>
       <memory> M </memory>
       <results> Rs </results>
       <registry> ... T |-> toolMeta(T, E, _, _) ... </registry>
       <calls> Cs => Cs[C <- call(C, T, Args,
                 joinN(labelOfArgs(Args, M, P, Rs), planLabel(P)),
                 joinN(labelOfArgs(Args, M, P, Rs), planLabel(P)),
                 anyObj, defaultDest(E))] </calls>
       <trace> Tlog => Tlog ListItem(teBindArgs(C, T)) </trace>
    requires isVal(P) andBool argsOk(Args, M, P, Rs)

  // R6b. bindCall (v2): explicit control and payload arguments.
  rule <k> bindCall(C, T, CtlArgs, PayArgs, O, D) ; Rest => Rest ...</k>
       <plan> P </plan>
       <memory> M </memory>
       <results> Rs </results>
       <registry> ... T |-> toolMeta(T, _, _, _) ... </registry>
       <calls> Cs => Cs[C <- call(C, T, CtlArgs,
                 joinN(labelOfArgs(CtlArgs, M, P, Rs), planLabel(P)),
                 labelOfArgs(PayArgs, M, P, Rs), O, D)] </calls>
       <trace> Tlog => Tlog ListItem(teBindArgs(C, T)) </trace>
    requires argsOk(CtlArgs, M, P, Rs) andBool argsOk(PayArgs, M, P, Rs)

  rule <k> bindArgs(_, _, _) ; Rest => Rest ...</k>
       <inputError> _ => 1 </inputError>
       <trace> Tr => Tr ListItem(teInputError) </trace>  [owise]
  rule <k> bindCall(_, _, _, _, _, _) ; Rest => Rest ...</k>
       <inputError> _ => 1 </inputError>
       <trace> Tr => Tr ListItem(teInputError) </trace>  [owise]

  // R7. requestAuth
  rule <k> requestAuth(C, Sc) ; Rest => Rest ...</k>
       <authReq> AR => AR[C <- Sc] </authReq>
       <trace> Tlog => Tlog ListItem(teRequestAuth(C, Sc)) </trace>

  // R8. grantAuth: legacy grants become anyAgent permissions; unknown scopes
  // are an input error (v1 silently treated them as covering everything).
  rule <k> grantAuth(G) ; Rest => Rest ...</k>
       <perms> Ps => Ps SetItem(normGrant(G)) </perms>
       <inputError> IE => #if isKnownScope(scopeOfGrant(G)) #then IE #else 1 #fi </inputError>
       <trace> Tlog => Tlog ListItem(teGrantAuth(normGrant(G))) </trace>

  // R9. execute: permissive; consumes a pending legacy confirmation.
  rule <k> execute(C) ; Rest => Rest ...</k>
       <calls>    ... C |-> call(C, T, _, Lc, Lp, O, D) ... </calls>
       <registry> ... T |-> toolMeta(T, E, _, Lmeta) ... </registry>
       <executed> Ex => Ex |Set SetItem(C) </executed>
       <curAgent> G </curAgent>
       <pendingConfirm> PC => 0 </pendingConfirm>
       <endorsed> En => #if PC ==Int 1 #then En |Set SetItem(C) #else En #fi </endorsed>
       <trace> Tlog => Tlog ListItem(teExecute(C, T, E, Lc, Lp, Lmeta, O, D, G)) </trace>
  rule <k> execute(_) ; Rest => Rest ...</k>
       <inputError> _ => 1 </inputError>
       <trace> Tr => Tr ListItem(teInputError) </trace>  [owise]

  // R10. observeResult: the result joins its inputs (ctl and pay) and the tool.
  // Only an executed call has a result; otherwise the input is ill-formed.
  rule <k> observeResult(C, V) ; Rest => Rest ...</k>
       <calls>    ... C |-> call(C, T, _, Lc, Lp, _, _) ... </calls>
       <executed> Ex </executed>
       <registry> ... T |-> toolMeta(T, E, Tr0, _) ... </registry>
       <results> Rs => Rs[C <- val(valIdOf(V),
                   markResult(C, E, joinN(labelOfVal(V), joinN(Lc, joinN(Lp,
                     lbl(srcFact(tool(T), false, untrustedT(Tr0), .Set), Tr0,
                         public, toolResult, .Set, false, untrustedT(Tr0)))))))] </results>
       <trace> Tlog => Tlog ListItem(teObserveResult(C, val(valIdOf(V),
                   markResult(C, E, joinN(labelOfVal(V), joinN(Lc, joinN(Lp,
                     lbl(srcFact(tool(T), false, untrustedT(Tr0), .Set), Tr0,
                         public, toolResult, .Set, false, untrustedT(Tr0))))))))) </trace>
    requires C in Ex
  rule <k> observeResult(_, _) ; Rest => Rest ...</k>
       <inputError> _ => 1 </inputError>
       <trace> Tr => Tr ListItem(teInputError) </trace>  [owise]

  syntax Int ::= valIdOf(Val) [function, total]
  rule valIdOf(val(N, _)) => N

  // R11. writeMemory / writeMemoryFrom: every write is a new version.
  rule <k> writeMemory(K, V) ; Rest => Rest ...</k>
       <memVer> Ver => Ver +Int 1 </memVer>
       <memory> M => M[K <- mv(normV(V), Ver +Int 1)] </memory>
       <trace> Tlog => Tlog ListItem(teWriteMemory(K, normV(V))) </trace>
  rule <k> writeMemoryFrom(K, Args) ; Rest => Rest ...</k>
       <plan> P </plan>
       <results> Rs </results>
       <memVer> Ver => Ver +Int 1 </memVer>
       <valCtr> N => N +Int 1 </valCtr>
       <memory> M => M[K <- mv(val(N, labelOfArgs(Args, M, P, Rs)), Ver +Int 1)] </memory>
       <trace> Tlog => Tlog ListItem(teWriteMemory(K, val(N, labelOfArgs(Args, M, P, Rs)))) </trace>
    requires argsOk(Args, M, P, Rs)
  rule <k> writeMemoryFrom(_, _) ; Rest => Rest ...</k>
       <inputError> _ => 1 </inputError>
       <trace> Tr => Tr ListItem(teInputError) </trace>  [owise]

  // R12. delegate (legacy landmark)
  rule <k> delegate(A) ; Rest => Rest ...</k>
       <trace> Tlog => Tlog ListItem(teDelegate(A)) </trace>

  // R13. audit; audit(userConfirmed) endorses the next executed call.
  rule <k> audit(userConfirmed) ; Rest => Rest ...</k>
       <pendingConfirm> _ => 1 </pendingConfirm>
       <trace> Tlog => Tlog ListItem(teAudit(userConfirmed)) </trace>
  rule <k> audit(E) ; Rest => Rest ...</k>
       <trace> Tlog => Tlog ListItem(teAudit(E)) </trace>
    requires E =/=K userConfirmed

  // ---- v2 actions ---------------------------------------------------------
  rule <k> release(O, C, R, Iss) ; Rest => Rest ...</k>
       <relDelegs> RDs </relDelegs>
       <releases> Rels => #if actsFor(Iss, O, RDs, C, readersSet(R))
                          #then Rels SetItem(rel(O, C, rs(readersSet(R))))
                          #else Rels #fi </releases>
       <trace> Tlog => Tlog ListItem(teRelease(O, C, R, Iss,
                 actsFor(Iss, O, RDs, C, readersSet(R)))) </trace>

  rule <k> delegateRelease(O, G, C, R) ; Rest => Rest ...</k>
       <relDelegs> RDs => RDs SetItem(relD(O, G, C, rs(readersSet(R)))) </relDelegs>
       <trace> Tlog => Tlog ListItem(teDelegateRelease(O, G, C, R)) </trace>

  rule <k> delegateTask(D, G, Sc, E, O, Ds) ; Rest => Rest ...</k>
       <delegations> Dl => Dl SetItem(dlg(D, G, Sc, E, O, Ds)) </delegations>
       <inputError> IE => #if isKnownScope(Sc) #then IE #else 1 #fi </inputError>
       <trace> Tlog => Tlog ListItem(teDelegateTask(D, G)) </trace>

  rule <k> endorse(C) ; Rest => Rest ...</k>
       <endorsed> En => En |Set SetItem(C) </endorsed>
       <trace> Tlog => Tlog ListItem(teEndorse(C)) </trace>

  rule <k> approveTool(T) ; Rest => Rest ...</k>
       <approvedTools> A => A |Set SetItem(T) </approvedTools>
       <trace> Tlog => Tlog ListItem(teApproveTool(T)) </trace>

  rule <k> taskPolicy(tools(Ts), objs(Os), dests(Ds)) ; Rest => Rest ...</k>
       <taskDeclared> _ => 1 </taskDeclared>
       <taskTools> _ => toolSet(Ts) </taskTools>
       <taskObjs>  _ => objSet(Os) </taskObjs>
       <taskDests> _ => dset(Ds) </taskDests>
       <trace> Tlog => Tlog ListItem(teTaskPolicy) </trace>

  rule <k> argsDeviate(C) ; Rest => Rest ...</k>
       <deviates> Dv => Dv |Set SetItem(C) </deviates>
       <trace> Tlog => Tlog ListItem(teArgsDeviate(C)) </trace>

  rule <k> declareInternal(D) ; Rest => Rest ...</k>
       <internalDests> I => I |Set SetItem(D) </internalDests>

endmodule
