# Postfiatd trust-line freeze, authorization, and clawback evidence

Pinned commit: `0085a1ff885d6a446369cf73a4430f75af22be55`
(postfiatorg/postfiatd). Every line citation below was verified with
`grep -n` / direct reads on a local checkout at that pin
(`git rev-parse HEAD` equal to the pin). Labels: **verified** =
citation plus harness case; **modelled** = branch order or state
transition reproduced in `harness/model.py`; **documented-only** =
cited in source, not modelled; **unproven** = not established by
this pack.

Limits, stated plainly: no live node was run, no transaction was
signed or applied, and no ledger was observed. Live behaviour,
amendment state (featureDeepFreeze, featureClawback,
featureAMMClawback, featureDisallowIncoming, fixDisallowIncomingV1,
fixTrustLinesToSelf, fix1578, fixFrozenLPTokenTransfer,
featureSingleAssetVault, featureMPTokensV1), configured reserve
settings, and actual account/line state are **unproven**. The
harness is a synthetic Python-stdlib model over the cited rules:
accounts are ordered synthetic labels, amounts are plain numbers,
amendment booleans are inputs. It does not reproduce `STAmount`
mantissa/exponent rounding, directory insertion failure modes,
signing/sequence/fee handling in the generic transactor, or MPT
clawback arithmetic beyond the branch table in section 7. Search
results stated as "none found" cover the files named, at the pin,
and nothing wider.

File shorthands: SetTrust.cpp / SetAccount.cpp / Clawback.cpp /
AMMClawback.cpp / CreateOffer.cpp / OfferStream.cpp /
CreateCheck.cpp / CashCheck.cpp / Escrow.cpp / AMMCreate.cpp /
AMMDeposit.cpp / AMMWithdraw.cpp / NFTokenUtils.cpp /
InvariantCheck.cpp / Payment.cpp / PayChan.cpp =
`src/xrpld/app/tx/detail/<name>`; View.cpp =
`src/libxrpl/ledger/View.cpp`; View.h = `include/xrpl/ledger/View.h`;
TxFlags.h = `include/xrpl/protocol/TxFlags.h`; LedgerFormats.h =
`include/xrpl/protocol/LedgerFormats.h`; TER.h =
`include/xrpl/protocol/TER.h`; StepChecks.h =
`src/xrpld/app/paths/detail/StepChecks.h`; transactions.macro =
`include/xrpl/protocol/detail/transactions.macro`; Transactor.h =
`src/xrpld/app/tx/detail/Transactor.h`; Fees.h =
`include/xrpl/protocol/Fees.h`; Quality.h =
`include/xrpl/protocol/Quality.h`.

## 1. Flag constants

- TrustSet transaction flags (TxFlags.h:115-125): tfSetfAuth
  0x00010000, tfSetNoRipple 0x00020000, tfClearNoRipple 0x00040000,
  tfSetFreeze 0x00100000, tfClearFreeze 0x00200000, tfSetDeepFreeze
  0x00400000, tfClearDeepFreeze 0x00800000. There is no
  clear-authorization flag and no tfSetAuth spelling variant; the
  mask tfTrustSetMask admits exactly the universal flags plus these
  seven, and tfTrustSetPermissionMask (delegate granular use,
  section 8) admits only tfSetfAuth/tfSetFreeze/tfClearFreeze.
  **verified** (`flag_constants`)
- AccountSet SetFlag/ClearFlag values (TxFlags.h:78-94):
  asfRequireAuth 2, asfNoFreeze 6, asfGlobalFreeze 7,
  asfDefaultRipple 8, asfAllowTrustLineClawback 16.
  **verified** (`flag_constants`)
- AccountRoot ledger flags (LedgerFormats.h:128-152):
  lsfRequireAuth 0x00040000, lsfNoFreeze 0x00200000, lsfGlobalFreeze
  0x00400000, lsfDefaultRipple 0x00800000, lsfAllowTrustLineClawback
  0x80000000. **verified** (`flag_constants`)
- RippleState ledger flags (LedgerFormats.h:159-168): lsfLowReserve
  0x00010000, lsfHighReserve 0x00020000, lsfLowAuth 0x00040000,
  lsfHighAuth 0x00080000, lsfLowNoRipple 0x00100000,
  lsfHighNoRipple 0x00200000, lsfLowFreeze 0x00400000,
  lsfHighFreeze 0x00800000, lsfLowDeepFreeze 0x02000000,
  lsfHighDeepFreeze 0x04000000. "Low"/"high" is account-ID order:
  the acting account is high when its ID exceeds the counterparty's
  (SetTrust.cpp:377-378). **verified** (`flag_constants`)
- Clawback flags: tfClawbackMask admits only universal flags
  (TxFlags.h:241); AMMClawback adds tfClawTwoAssets 0x00000001
  (TxFlags.h:262-263). **verified** (`flag_constants`)
- QUALITY_ONE is 1,000,000,000 (Quality.h:102), the normalization
  sentinel for quality fields in section 2. **verified**
  (`settrust_modify_quality`)

## 2. SetTrust (TrustSet): preflight, preclaim, apply

Transaction type ttTRUST_SET (20) carries no amendment feature
(transactions.macro:305-313), so TrustSet itself is never
temDISABLED by the generic feature gate (Transactor.h:413-424);
individual flags are gated instead (below). **verified**
(`tx_amendment_gates`)

Preflight branch order (SetTrust.cpp:77-128), first match wins:
(1) deep-freeze flags present while featureDeepFreeze is disabled
temINVALID_FLAG, checked before the amount; (2) limit amount not
legal-net temBAD_AMOUNT; (3) native (XRP) limit temBAD_LIMIT;
(4) badCurrency temBAD_CURRENCY; (5) negative limit temBAD_LIMIT;
(6) missing/zero issuer in the limit amount temDST_NEEDED. A zero
limit passes preflight. QualityIn/QualityOut have no range
validation in preflight; any uint32 is accepted there and only
normalized in apply. **verified** (`settrust_preflight_order`);
isLegalNet itself (STAmount.h:633-636, native mantissa bound) is
**documented-only**.

Preclaim branch order (SetTrust.cpp:194-364):
(1) acting account missing terNO_ACCOUNT; (2) tfSetfAuth while the
acting account lacks lsfRequireAuth tefNO_AUTH_REQUIRED, before any
destination check; (3) limit issuer equal to acting account
temDST_IS_SRC, unconditionally under fixTrustLinesToSelf, and
without it only when no self line already exists (an existing self
line is left for apply to delete); (4) destination account missing
tecNO_DST, but only when featureDisallowIncoming, ammEnabled, or
featureSingleAssetVault is on, otherwise the missing destination is
caught in apply (also tecNO_DST, SetTrust.cpp:443-449);
(5) destination lsfDisallowIncomingTrustline tecNO_PERMISSION under
featureDisallowIncoming, excused when fixDisallowIncomingV1 is on
and the line already exists; (6) pseudo-account destination:
AMM pseudo-account allows an existing line, else tecAMM_EMPTY for a
zero LP balance and tecNO_PERMISSION for a non-LP currency;
vault/loan-broker pseudo-account allows only an existing line, else
tecNO_PERMISSION; any other pseudo-account tecPSEUDO_ACCOUNT;
(7) freeze invariants, only under featureDeepFreeze (section 3).
**verified** (`settrust_preclaim_auth_self_dst`,
`settrust_preclaim_pseudo_dst`); the amendment combination in
branch (4) is **modelled** as always-on in the harness and the
ammEnabled definition is **documented-only**.

Apply, existing line (SetTrust.cpp:456-695):
- The acting side's limit is replaced unconditionally; the other
  side's limit, and the balance (sfBalance in low-side terms), are
  read back unchanged. **documented-only** for the field writes,
  **modelled** for the reserve consequences below.
- QualityIn/QualityOut (SetTrust.cpp:496-570): absent field keeps
  the stored value; present zero clears the field; present nonzero
  stores it on the acting side. QualityOut equal to QUALITY_ONE is
  normalized to 0 before this (SetTrust.cpp:408-413), so it clears;
  a stored QUALITY_ONE in any of the four quality fields reads back
  as 0 for reserve purposes. **verified** (`settrust_modify_quality`)
- No-ripple (SetTrust.cpp:572-588): tfSetNoRipple without
  tfClearNoRipple sets the acting side's lsf*NoRipple only when the
  acting side's balance is >= 0; on a negative balance it returns
  tecNO_PERMISSION under fix1578 and silently does not set the flag
  without it. tfClearNoRipple without tfSetNoRipple clears the
  flag. Both flags together: neither branch runs, flag unchanged.
  **verified** (`settrust_modify_noripple`)
- Freeze flags go through computeFreezeFlags (section 3).
  Authorization (SetTrust.cpp:630-633): tfSetfAuth ORs the acting
  side's lsf*Auth; there is no clearing branch anywhere in
  SetTrust.cpp, so the bit operation itself is idempotent and
  authorization cannot be revoked by TrustSet. That does not make
  the whole transaction an idempotent tesSUCCESS: preclaim can
  still reject tfSetfAuth when the acting account lacks
  lsfRequireAuth (tefNO_AUTH_REQUIRED, SetTrust.cpp:204-210), other
  preclaim/apply validation can fail, and touching an
  already-authorized line that is otherwise in default state
  deletes the line (deletion branch below). **verified**
  (`settrust_modify_auth_idempotent`)
- Reserve/owner-count (SetTrust.cpp:611-687): a side counts toward
  reserve when it has nonzero quality in or out, a no-ripple flag
  state differing from that account's lsfDefaultRipple, its freeze
  flag set, a nonzero limit, or a positive balance. Deep-freeze and
  auth flags are not in this list. Transitions adjust that side's
  owner count by exactly +1/-1 and toggle lsfLowReserve/
  lsfHighReserve (transitions at SetTrust.cpp:635-667). If neither
  side counts, the line is deleted (trustDelete,
  SetTrust.cpp:672-677) even if auth or deep-freeze flags were
  just set; deletion is checked before the reserve-funds test.
  Otherwise, if the acting side's reserve newly increased and the
  prior balance is below reserveCreate, tecINSUF_RESERVE_LINE
  (SetTrust.cpp:680-687). reserveCreate is 0
  when the acting account owns fewer than 2 items, else
  accountReserve(ownerCount + 1) = reserve base + (ownerCount + 1)
  x increment (SetTrust.cpp:388-406; Fees.h:49-52); configured
  base/increment values are **unproven**. **verified**
  (`reserve_create_formula`, `settrust_modify_freeze_transitions`,
  `settrust_delete_default_conditions`,
  `settrust_modify_insufficient_reserve`)

Apply, no existing line (SetTrust.cpp:696-749):
- Redundant defaults tecNO_LINE_REDUNDANT when limit is zero,
  quality in/out are absent or zero (after QUALITY_ONE
  normalization of quality out), and tfSetfAuth is absent. Freeze
  and no-ripple flags do not defeat redundancy: setting freeze on a
  nonexistent line with a zero limit returns tecNO_LINE_REDUNDANT
  and creates nothing. A zero limit with tfSetfAuth does create the
  line. **verified** (`settrust_create_redundant`)
- Else prior balance below reserveCreate tecNO_LINE_INSUF_RESERVE
  (distinct from the modify-path tecINSUF_RESERVE_LINE).
  **verified** (`settrust_create_insufficient_reserve`)
- Else trustCreate (View.cpp:1657-1795): inserts the RippleState in
  both owner directories (tecDIR_FULL on directory failure,
  **documented-only**), sets the acting side's limit and a zero
  limit for the peer, stores nonzero qualities, sets the acting
  side's reserve flag plus auth/no-ripple/freeze/deep-freeze flags
  as requested (freeze passed as tfSetFreeze && !tfClearFreeze,
  deep freeze passed raw, SetTrust.cpp:737-740), sets the peer
  side's no-ripple flag when the peer lacks lsfDefaultRipple, and
  increments only the acting account's owner count by 1.
  **verified** (`settrust_create_line_flags`)

## 3. Freeze state transitions and invariants

computeFreezeFlags (SetTrust.cpp:34-64) is the single transition
function for both preclaim projection and apply: set-freeze applies
only without clear-freeze and without lsfNoFreeze on the acting
account; clear-freeze applies only without set-freeze; deep freeze
mirrors this independently. Both set and clear together leave the
flag unchanged at this layer. **verified** (`compute_freeze_flags`)

Preclaim invariants, enforced only when featureDeepFreeze is
enabled (SetTrust.cpp:310-361), in order: lsfNoFreeze with
tfSetFreeze or tfSetDeepFreeze tecNO_PERMISSION; any set-freeze/
set-deep-freeze combined with any clear-freeze/clear-deep-freeze in
one transaction tecNO_PERMISSION; projected state (computeFreezeFlags
over the current line, or zero flags when no line exists) with deep
freeze set but freeze unset on the acting side tecNO_PERMISSION.
Consequences: deep freeze without freeze fails on a new line and on
an existing unfrozen line (the projection runs over the current
line flags, SetTrust.cpp:333-359), while freeze and deep freeze set
together on an existing unfrozen line passes and apply sets both
bits, with the freeze bit keeping that side reserve-counted even at
a zero limit; deep freeze on an already frozen line passes;
clearing freeze while deep frozen fails; clearing both together
passes. When featureDeepFreeze is disabled this whole block is
skipped, so a regular freeze request from an lsfNoFreeze account
passes preclaim and is then silently not applied by
computeFreezeFlags in apply. **verified**
(`settrust_preclaim_freeze_invariants`,
`settrust_deep_freeze_existing_unfrozen`,
`settrust_modify_freeze_transitions`)

Account-level freeze flags (SetAccount.cpp:443-474): asfNoFreeze
sets lsfNoFreeze and requires the master key unless lsfDisableMaster
is already set, else tecNEED_MASTER_KEY; no branch clears
lsfNoFreeze, so it is permanent in this code. asfGlobalFreeze sets
lsfGlobalFreeze with no key restriction stated in the branch;
clearing it is silently ignored while lsfNoFreeze is set on the
account (including set in the same transaction, since the check
reads the updated flags), and works otherwise. **verified**
(`accountset_nofreeze_globalfreeze`)

## 4. Freeze helpers

- isGlobalFrozen(view, issuer) (View.cpp:183-191): false for an XRP
  issuer or a missing issuer account; otherwise the issuer's
  lsfGlobalFreeze. **verified** (`is_global_frozen_helper`)
- isFrozen(view, account, currency, issuer) (View.cpp:248-270):
  false for XRP currency; true when the issuer is globally frozen
  (including when account == issuer); otherwise true only when the
  issuer-side freeze flag is set on the account-issuer line
  (lsfHighFreeze when issuer > account, else lsfLowFreeze). The
  holder-side freeze flag alone does not make isFrozen true, and a
  deep-freeze flag alone does not either. **verified**
  (`is_frozen_helper`)
- isIndividualFrozen (View.cpp:215-232) is isFrozen without the
  global check: issuer-side freeze flag only, false for XRP, for
  account == issuer, and when no line exists. **verified**
  (`freeze_consumers_model`, including its AMM deposit/withdraw
  use below)
- isDeepFrozen(view, account, currency, issuer)
  (View.cpp:351-374): false for XRP, for account == issuer, and
  when no line exists; otherwise true when either side's deep-freeze
  flag is set, regardless of which side set it. Global freeze alone
  does not make isDeepFrozen true. **verified**
  (`is_deep_frozen_helper`)
- accountHolds for an IOU (View.cpp:387-428,461-499): with
  fhZERO_IF_FROZEN, a frozen or deep-frozen line (or, under
  fixFrozenLPTokenTransfer, an LP token whose pool assets are
  frozen for the account) reads as zero; with fhIGNORE_FREEZE the
  signed balance is returned regardless. A missing line reads zero.
  **verified** (`account_holds_freeze_handling`); the LP-token
  sub-branch is **documented-only**.
- checkFrozen/checkDeepFrozen wrappers (View.h:181-317) map the
  helpers to tecFROZEN for IOUs and tecLOCKED for MPTs.
  **documented-only**

## 5. Authorization

- Setting asfRequireAuth (SetAccount.cpp:247-275,354-375): preclaim
  requires an empty owner directory when the flag is not already
  set, else terOWNERS on a retry-flagged attempt and tecOWNERS
  otherwise; already-set with a nonempty directory passes. Apply
  sets lsfRequireAuth; clearing it (asfRequireAuth in ClearFlag, or
  tfOptionalAuth) has no owner-directory condition in preclaim and
  clears the flag in apply. Setting and clearing in one transaction,
  or SetFlag == ClearFlag, is temINVALID_FLAG in preflight
  (SetAccount.cpp:69-100). **verified** (`accountset_requireauth`)
- Granting authorization is the issuer's TrustSet with tfSetfAuth
  against the holder's line; preclaim rejects it with
  tefNO_AUTH_REQUIRED when the issuer has not set lsfRequireAuth
  (SetTrust.cpp:204-210). The auth flag is stored on the issuer's
  side of the line (section 2). **verified**
  (`settrust_preclaim_auth_self_dst`, `settrust_create_line_flags`)
- requireAuth(view, issue, account) (View.cpp:3128-3159; contract in
  View.h:986-1010): XRP or account == issuer passes; StrongAuth with
  no line tecNO_LINE; issuer lsfRequireAuth with a line passes only
  when the issuer-side auth flag is set (lsfLowAuth when account >
  issuer, else lsfHighAuth), else tecNO_AUTH; issuer lsfRequireAuth
  with no line tecNO_LINE in every mode; no lsfRequireAuth passes
  even with no line in WeakAuth/Legacy mode. A holder-side auth flag
  does not satisfy the check. **verified** (`require_auth_helper`)
- Revocation limits: no TrustSet flag clears lsf*Auth (section 2),
  and the auth flag does not keep a line alive against the
  default-state deletion rule, so an authorized zero-limit,
  zero-balance line in otherwise default state is deleted by a
  TrustSet that touches it. Clearing lsfRequireAuth on the issuer
  makes requireAuth pass for everyone without touching line flags.
  **verified** (`settrust_delete_default_conditions`,
  `accountset_requireauth`)
- Interaction with freeze/clawback: authorization, freeze, and
  clawback flags are independent bits; no cited branch makes
  tfSetfAuth fail because a line is frozen, or freeze fail because a
  line is unauthorized. Clawback's IOU preclaim does not call
  requireAuth at all (section 7), while its MPT branch reads holds
  with ahIGNORE_AUTH (Clawback.cpp:182-189). **documented-only**
  (absence of a branch in the cited functions)

## 6. Which operations consult freeze/authorization

Each row was found by searching the named file at the pin. The
freeze/authorization branches below are **verified** by
`freeze_consumers_model`: the harness encodes each consumer's
branch order as a model function over line flags, account order,
and global-freeze state, and asserts the result code each cited
branch returns (including the negative cases where a normal
freeze, a holder-side freeze, or a deep freeze does not trigger
that consumer's branch). Branches of those transactions outside
the cited freeze/auth checks are not modelled. PayChan is the
exception: its row is a **documented-only** search result and is
deliberately not a harness assertion.

- Payment path (IOU): Payment.cpp itself contains no isFrozen/
  freeze reference for IOUs (its freeze/auth calls at
  Payment.cpp:548-585 are the MPT direct-payment branch,
  tecLOCKED); IOU path steps consult checkFreeze
  (StepChecks.h:32-85), called from DirectStep.cpp:909 and
  XRPEndpointStep.cpp:361: destination global freeze, destination-
  side line freeze, or either-side deep freeze returns terNO_LINE
  for that step, not tecFROZEN. A source-side-only normal freeze
  does not block the step. **verified** (`check_freeze_payment_step`)
- Offers: CreateOffer preclaim returns tecFROZEN when either
  asset's issuer is globally frozen, and tecUNFUNDED_OFFER when the
  taker-gets funds read zero under fhZERO_IF_FROZEN
  (CreateOffer.cpp:171-184). checkAcceptAsset (CreateOffer.cpp:
  233-318) returns tecFROZEN only for either-side deep freeze on
  the accepting account's line; a normal freeze does not block
  accepting. OfferStream removes a resting offer whose owner is
  deep frozen on the input issue, and reads owner funds with
  fhZERO_IF_FROZEN (OfferStream.cpp:280-330).
- Checks: CreateCheck preclaim returns tecFROZEN for a globally
  frozen currency, an issuer-side freeze on the creator's line, or
  a destination-side freeze on the destination's line, and allows
  creating a check for a currency the creator has no line for
  (CreateCheck.cpp:102-146). CashCheck preclaim reads the check
  owner's funds with fhZERO_IF_FROZEN (tecPATH_PARTIAL when short,
  so a frozen or deep-frozen owner balance fails there first),
  enforces destination authorization inline (tecNO_AUTH), and
  returns tecFROZEN when the destination line isFrozen
  (CashCheck.cpp:150-237); a deep freeze on the destination line
  alone does not trigger that isFrozen branch in preclaim.
- Escrow: EscrowCreate IOU preclaim checks requireAuth for account
  and destination, then isFrozen for both, tecFROZEN, then reads
  spendable under fhIGNORE_FREEZE (Escrow.cpp:240-279); a deep
  freeze alone triggers neither isFrozen branch in that preclaim.
  EscrowFinish IOU preclaim checks requireAuth for the destination
  and isDeepFrozen only; a normal freeze does not block finishing
  (Escrow.cpp:715-737).
- AMM: AMMCreate preclaim requireAuth for both assets, then
  isFrozen on either asset tecFROZEN (AMMCreate.cpp:96-118).
  AMMDeposit checks requireAuth + isFrozen per pool asset only
  under featureAMMClawback, plus per-amount requireAuth, AMM-account
  isFrozen, and depositor isIndividualFrozen (AMMDeposit.cpp:
  246-326). AMMWithdraw per-amount requireAuth, AMM-account
  isFrozen, and withdrawer isIndividualFrozen (AMMWithdraw.cpp:
  208-252). AMMUtils LP-token freeze reads are at AMMUtils.cpp:137
  and 224 (`src/xrpld/app/misc/detail/AMMUtils.cpp`),
  **documented-only**.
- NFToken IOU settlement: isFrozen checks at NFTokenUtils.cpp:927
  and 941 (tecFROZEN), and checkTrustlineDeepFrozen
  (NFTokenUtils.cpp:1153-1204) gated on featureDeepFreeze, returning
  tecFROZEN for either-side deep freeze and tesSUCCESS when no line
  exists. **documented-only**
- PayChan: searching PayChan.cpp at the pin for freeze/frozen/
  requireAuth references found none; payment channels in this file
  are XRP-denominated and no trust-line freeze consultation was
  found there. Stated as a search result over that file only.
  **documented-only** (not modelled, no harness case)
- Invariant backstop: TransfersNotFrozen (InvariantCheck.cpp:
  785-830,943-1031) rejects a balance change when the issuer is
  globally frozen, the line is deep frozen on the issuer's side, or
  the sending side's freeze flag is set, with two allowances: flows
  that only return tokens to the issuer or only issue from the
  issuer pass, and a transaction carrying the overrideFreeze
  privilege passes unless it is an AMM line without global freeze.
  Enforcement is gated on featureDeepFreeze; without it the check
  logs/asserts but allows. **modelled**
  (`invariant_transfers_not_frozen`); the balance-change collection
  feeding it is **documented-only**.

## 7. Clawback

Amendment gating: ttCLAWBACK (30) requires featureClawback and
ttAMM_CLAWBACK (31) requires featureAMMClawback
(transactions.macro:406-429); the generic preflight returns
temDISABLED when the feature is off, before the transaction's own
preflight (Transactor.h:413-424). The two gates are independent:
featureClawback alone does not enable AMMClawback. **verified**
(`tx_amendment_gates`)

Enabling clawback on an account (SetAccount.cpp:277-310,661-667),
only under featureClawback: setting asfAllowTrustLineClawback fails
tecNO_PERMISSION when lsfNoFreeze is set (checked first), then
tecOWNERS when the owner directory is nonempty, so in practice it
must be set before the account owns anything, including trust
lines. Setting asfNoFreeze fails tecNO_PERMISSION when
lsfAllowTrustLineClawback is already set. With featureClawback off,
both preclaim branches are skipped and apply does not set
lsfAllowTrustLineClawback: the AccountSet succeeds and the flag
stays unset, and asfNoFreeze can then be set on an account that
already carries the clawback flag. No branch clears
lsfAllowTrustLineClawback: ClearFlag 16 is a silent no-op and the
flag, once set, stays set in this code, including after trust lines
exist; combined preclaim+apply with a nonempty owner directory and
existing trust lines is still a tesSUCCESS no-op, because preclaim
has no clear branch to fail (SetAccount.cpp:247-309) and apply only
sets the flag (661-667). Setting and clearing the same flag in one
transaction is temINVALID_FLAG in preflight (SetAccount.cpp:79-83).
**verified** (`accountset_clawback_flag_set`,
`accountset_clawback_clear_and_conflict`,
`accountset_clawback_clear_nonempty_owner_dir`)

IOU Clawback preflight (Clawback.cpp:35-52): the amount's issuer
field encodes the holder. Holder field present temMALFORMED
(checked first); account == holder, XRP amount, or amount <= 0
temBAD_AMOUNT. There is no separate issuer field to mismatch: the
signing account is treated as the issuer, so a non-issuer caller
addresses the (holder, caller, currency) line, which normally does
not exist and fails tecNO_LINE in preclaim. **verified**
(`clawback_preflight_iou`, `clawback_preclaim_order`)

IOU Clawback preclaim branch order (Clawback.cpp:105-156,194-221):
(1) issuer or holder account missing terNO_ACCOUNT; (2) holder is
a pseudo-account under featureSingleAssetVault tecPSEUDO_ACCOUNT,
else holder has an AMM id tecAMM_ACCOUNT (AMM pool balances are
clawed back with AMMClawback instead); (3) issuer lacks
lsfAllowTrustLineClawback or has lsfNoFreeze tecNO_PERMISSION;
(4) no trust line tecNO_LINE; (5) balance-sign/address-order
mismatch tecNO_PERMISSION (positive sfBalance requires the issuer
to be the high account, negative requires low; this is the
structural check that the holder actually holds the caller's
issuance); (6) holder's accountHolds under fhIGNORE_FREEZE <= 0
tecINSUFFICIENT_FUNDS. Freeze state of the line is not a preclaim
condition. **verified** (`clawback_preclaim_order`)

IOU Clawback apply (Clawback.cpp:227-256): moves
min(spendable, amount) from holder to issuer via rippleCredit,
spendable read with fhIGNORE_FREEZE, so a frozen, deep-frozen, or
globally frozen balance is still clawbackable and an amount over
the balance is capped at the balance rather than failing; the
end-to-end case derives spendable inside the model from the line's
freeze state and contrasts it with the fhZERO_IF_FROZEN reading of
the same state. rippleCredit's own failure modes are
**documented-only**. **verified** (`clawback_apply_min`,
`clawback_frozen_deep_frozen_end_to_end`)

MPT Clawback branches (Clawback.cpp:54-76,158-192,258-282):
preflight requires featureMPTokensV1 (temDISABLED), a holder field
(temMALFORMED when absent or equal to the account), and a positive
amount within the MPT maximum (temBAD_AMOUNT). Preclaim:
tecOBJECT_NOT_FOUND for a missing issuance, tecNO_PERMISSION when
the issuance lacks lsfMPTCanClawback or its issuer is not the
caller (the explicit non-issuer check the IOU form lacks),
tecOBJECT_NOT_FOUND for a missing holder token,
tecINSUFFICIENT_FUNDS for zero holds under fhIGNORE_FREEZE +
ahIGNORE_AUTH. Apply caps at min(spendable, amount) the same way.
**documented-only** (not modelled; IOU scope above is the modelled
part)

AMMClawback, briefly (AMMClawback.cpp:36-300): preflight
temMALFORMED for holder == issuer or an XRP asset, temINVALID_FLAG
for tfClawTwoAssets when the two pool assets have different
issuers, temMALFORMED when the asset's issuer is not the caller,
temBAD_AMOUNT for an amount whose issue differs from the asset or
is <= 0; amount is optional. Preclaim: terNO_ACCOUNT for missing
issuer/holder, terNO_AMM for a missing pool, then the same
lsfAllowTrustLineClawback/lsfNoFreeze tecNO_PERMISSION gate as
IOU clawback. Apply withdraws the holder's LP position (all of it
when no amount is given; capped at all LP tokens when the amount
exceeds the position, AMMClawback.cpp:187-217,251-300) under
fhIGNORE_FREEZE and rippleCredits the withdrawn asset(s) to the
issuer; zero LP balance is tecAMM_BALANCE. The transaction carries
the overrideFreeze privilege (transactions.macro:421-429), which
the invariant in section 6 honours. **verified** for preflight/
preclaim (`ammclawback_preflight`, `ammclawback_preclaim`);
withdrawal arithmetic **documented-only**.

## 8. Delegated TrustSet

SetTrust::checkPermission (SetTrust.cpp:131-192): a delegate with
only granular permissions may set tfSetfAuth, tfSetFreeze, or
tfClearFreeze on an existing line, holding TrustlineAuthorize,
TrustlineFreeze, or TrustlineUnfreeze respectively; any other flag,
a quality field, a limit change, or a nonexistent line (creation)
returns tecNO_DELEGATE_PERMISSION. Deep-freeze flags are outside
the granular set and are rejected for granular delegates.
**modelled** (`delegate_settrust_permission`); full-permission
delegation is **documented-only**.

## 9. Exact result codes

Values from TER.h:87-143 (tem), 166-179 (tef), 214-228 (ter), 244
(tes), and 288-362 (tec), counting implicit enumerators from the
anchored values temMALFORMED -299, tefFAILURE -199, terRETRY -99,
tesSUCCESS 0, and the explicit tec values. **verified**
(`exact_result_codes`): temMALFORMED -299, temBAD_AMOUNT -298,
temBAD_CURRENCY -297, temBAD_LIMIT -293, temDST_IS_SRC -279,
temDST_NEEDED -278, temINVALID_FLAG -276, temDISABLED -273,
tefNO_AUTH_REQUIRED -191, terNO_ACCOUNT -96, terNO_LINE -94,
terOWNERS -93, terNO_AMM -87, tesSUCCESS 0,
tecINSUF_RESERVE_LINE 122, tecNO_DST 124,
tecNO_LINE_INSUF_RESERVE 126, tecNO_LINE_REDUNDANT 127, tecOWNERS
132, tecNO_AUTH 134, tecNO_LINE 135, tecFROZEN 137,
tecNO_PERMISSION 139, tecNEED_MASTER_KEY 142,
tecINSUFFICIENT_FUNDS 159, tecAMM_EMPTY 166, tecAMM_ACCOUNT 168,
tecPSEUDO_ACCOUNT 196, tecNO_DELEGATE_PERMISSION 198.

## 10. What remains unproven

Live amendment activation, configured reserve base/increment,
actual flag state on any real account or line, directory-full and
other ledger-shape failure modes, STAmount rounding at mantissa
boundaries, rippleCredit failure modes, MPT clawback arithmetic,
AMMClawback withdrawal arithmetic, pathfinding behaviour around a
terNO_LINE step, and any behaviour of operations not searched above
are **unproven** by this pack. The harness establishes the flag
values, branch orders, state transitions, boundary equalities, and
code values above at the pinned commit, and nothing about a running
ledger.
