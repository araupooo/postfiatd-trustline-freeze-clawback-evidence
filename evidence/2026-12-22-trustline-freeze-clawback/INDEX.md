# Index — 2026-12-22 trust-line freeze, authorization, and clawback

Pinned postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`.
Every claim in REPORT.md maps to a pinned citation or a harness case
(`harness/model.py`, output in `logs/harness.json` / `logs/harness.log`).
SetTrust.cpp / SetAccount.cpp / Clawback.cpp / AMMClawback.cpp /
CreateOffer.cpp / OfferStream.cpp / CreateCheck.cpp / CashCheck.cpp /
Escrow.cpp / AMMCreate.cpp / AMMDeposit.cpp / AMMWithdraw.cpp /
NFTokenUtils.cpp / InvariantCheck.cpp / Payment.cpp / PayChan.cpp =
`src/xrpld/app/tx/detail/<name>`; View.cpp = `src/libxrpl/ledger/View.cpp`;
View.h = `include/xrpl/ledger/View.h`;
TxFlags.h = `include/xrpl/protocol/TxFlags.h`;
LedgerFormats.h = `include/xrpl/protocol/LedgerFormats.h`;
TER.h = `include/xrpl/protocol/TER.h`;
StepChecks.h = `src/xrpld/app/paths/detail/StepChecks.h`;
transactions.macro = `include/xrpl/protocol/detail/transactions.macro`;
Transactor.h = `src/xrpld/app/tx/detail/Transactor.h`;
Fees.h = `include/xrpl/protocol/Fees.h`;
Quality.h = `include/xrpl/protocol/Quality.h`.

| Claim | Source / case | Label |
|---|---|---|
| TrustSet flag values and masks, no clear-auth flag (S1) | TxFlags.h:115-125; flag_constants | verified |
| AccountSet flag values asfRequireAuth/NoFreeze/GlobalFreeze/AllowTrustLineClawback (S1) | TxFlags.h:78-94; flag_constants | verified |
| AccountRoot lsf* values (S1) | LedgerFormats.h:128-152; flag_constants | verified |
| RippleState lsf* values, low/high by account order (S1) | LedgerFormats.h:159-168, SetTrust.cpp:377-378; flag_constants | verified |
| Clawback/AMMClawback flag masks (S1) | TxFlags.h:241,262-263; flag_constants | verified |
| QUALITY_ONE sentinel (S1) | Quality.h:102; settrust_modify_quality | verified |
| TrustSet has no amendment feature gate (S2) | transactions.macro:305-313, Transactor.h:413-424; tx_amendment_gates | verified |
| SetTrust preflight order incl. deep-freeze flag gate, limit checks (S2) | SetTrust.cpp:77-128; settrust_preflight_order | verified |
| isLegalNet definition (S2) | STAmount.h:633-636 | documented-only |
| SetTrust preclaim order: auth, self, dst, disallow-incoming (S2) | SetTrust.cpp:194-270; settrust_preclaim_auth_self_dst | verified |
| Pseudo-account destination branches (S2) | SetTrust.cpp:272-308; settrust_preclaim_pseudo_dst | verified |
| Quality set/clear/absent and QUALITY_ONE normalization (S2) | SetTrust.cpp:408-413,496-570; settrust_modify_quality | verified |
| No-ripple set/clear, negative balance, fix1578 (S2) | SetTrust.cpp:572-588; settrust_modify_noripple | verified |
| Auth OR-only, bit idempotent, no revocation branch; whole-tx tesSUCCESS not guaranteed (preclaim tefNO_AUTH_REQUIRED, default-line deletion) (S2) | SetTrust.cpp:630-633,204-210,672-677; settrust_modify_auth_idempotent | verified |
| Reserve-count conditions, owner-count transitions, delete-before-reserve-check (S2) | SetTrust.cpp:611-687 (conditions 611-620, transitions 635-667, deletion 672-677, insufficient reserve 680-687); settrust_modify_freeze_transitions, settrust_delete_default_conditions, settrust_modify_insufficient_reserve | verified |
| reserveCreate owner<2 rule and accountReserve formula (S2) | SetTrust.cpp:388-406, Fees.h:49-52; reserve_create_formula | verified |
| Redundant-default creation incl. freeze-with-no-line (S2) | SetTrust.cpp:696-712; settrust_create_redundant | verified |
| Creation insufficient reserve code (S2) | SetTrust.cpp:713-721; settrust_create_insufficient_reserve | verified |
| trustCreate flags (auth/no-ripple/freeze/deep-freeze args 737-740), peer no-ripple, owner +1 (S2) | SetTrust.cpp:722-749, View.cpp:1657-1795; settrust_create_line_flags | verified |
| computeFreezeFlags transitions (S3) | SetTrust.cpp:34-64; compute_freeze_flags | verified |
| Freeze preclaim invariants under featureDeepFreeze, incl. deep freeze on existing unfrozen line (S3) | SetTrust.cpp:310-361; settrust_preclaim_freeze_invariants, settrust_deep_freeze_existing_unfrozen | verified |
| NoFreeze master-key, permanence; GlobalFreeze set/clear rules (S3) | SetAccount.cpp:443-474; accountset_nofreeze_globalfreeze | verified |
| isGlobalFrozen (S4) | View.cpp:183-191; is_global_frozen_helper | verified |
| isFrozen issuer-side flag selection (S4) | View.cpp:248-270; is_frozen_helper | verified |
| isIndividualFrozen issuer-side only, no global check (S4) | View.cpp:215-232; freeze_consumers_model | verified |
| isDeepFrozen either-side (S4) | View.cpp:351-374; is_deep_frozen_helper | verified |
| accountHolds freeze handling (S4) | View.cpp:387-428,461-499; account_holds_freeze_handling | verified |
| checkFrozen/checkDeepFrozen wrappers (S4) | View.h:181-317 | documented-only |
| RequireAuth set/clear, owner-directory rule (S5) | SetAccount.cpp:69-100,247-275,354-375; accountset_requireauth | verified |
| requireAuth modes and issuer-side auth flag (S5) | View.cpp:3128-3159, View.h:986-1010; require_auth_helper | verified |
| Payment path checkFreeze terNO_LINE (S6) | StepChecks.h:32-85; check_freeze_payment_step | verified |
| Offer create/accept/stream freeze consultation, branch outcomes incl. normal-freeze negatives (S6) | CreateOffer.cpp:171-184,233-318, OfferStream.cpp:280-330; freeze_consumers_model | verified |
| Check create/cash freeze and auth consultation, branch outcomes incl. deep-freeze negatives (S6) | CreateCheck.cpp:102-146, CashCheck.cpp:150-237; freeze_consumers_model | verified |
| Escrow create/finish freeze and auth consultation, branch outcomes incl. normal/deep-freeze negatives (S6) | Escrow.cpp:240-279,715-737; freeze_consumers_model | verified |
| AMM create/deposit/withdraw freeze and auth consultation, branch order incl. featureAMMClawback gate (S6) | AMMCreate.cpp:96-118, AMMDeposit.cpp:246-326, AMMWithdraw.cpp:208-252; freeze_consumers_model | verified |
| NFToken settlement freeze checks (S6) | NFTokenUtils.cpp:927,941,1153-1204 | documented-only |
| PayChan.cpp freeze/auth reference search, none found (S6) | PayChan.cpp (whole file search at pin); no harness case | documented-only |
| TransfersNotFrozen invariant and allowances (S6) | InvariantCheck.cpp:785-830,943-1031; invariant_transfers_not_frozen | modelled |
| Clawback/AMMClawback amendment gates temDISABLED (S7) | transactions.macro:406-429, Transactor.h:413-424; tx_amendment_gates | verified |
| AllowTrustLineClawback set restrictions, NoFreeze conflict (S7) | SetAccount.cpp:277-310,661-667; accountset_clawback_flag_set | verified |
| Clearing AllowTrustLineClawback is a no-op, incl. combined preclaim+apply with nonempty owner directory / existing trust lines (S7) | SetAccount.cpp:247-309,661-667 (absent clear branches),79-83; accountset_clawback_clear_and_conflict, accountset_clawback_clear_nonempty_owner_dir | verified |
| IOU clawback preflight, holder encoding (S7) | Clawback.cpp:35-52; clawback_preflight_iou | verified |
| IOU clawback preclaim order incl. non-issuer tecNO_LINE (S7) | Clawback.cpp:105-156,194-221; clawback_preclaim_order | verified |
| Clawback apply min(spendable, amount), freeze/deep-freeze/global freeze ignored end to end, spendable derived in model (S7) | Clawback.cpp:105-156,194-221,227-256; clawback_apply_min, clawback_frozen_deep_frozen_end_to_end | verified |
| MPT clawback branches (S7) | Clawback.cpp:54-76,158-192,258-282 | documented-only |
| AMMClawback preflight/preclaim gates (S7) | AMMClawback.cpp:42-120; ammclawback_preflight, ammclawback_preclaim | verified |
| AMMClawback apply cap and overrideFreeze privilege (S7) | AMMClawback.cpp:187-217,251-300, transactions.macro:421-429 | documented-only |
| Delegated TrustSet granular permissions (S8) | SetTrust.cpp:131-192; delegate_settrust_permission | modelled |
| Exact result-code values (S9) | TER.h:87-143,166-179,214-228,244,288-362; exact_result_codes | verified |
| Canonical constants digest, full SHA-256, asserted against hardcoded expected value | harness/model.py EXPECTED_CONSTANTS_SHA256; constants_canonical_sha256_full | verified |
| Live amendment state, reserve settings, real account state (S10) | no live source consulted | unproven |
