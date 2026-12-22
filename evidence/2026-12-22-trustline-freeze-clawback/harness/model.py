#!/usr/bin/env python3
"""Offline trust-line freeze, authorization, and clawback model.

Pinned postfiatd 0085a1ff885d6a446369cf73a4430f75af22be55.
SetTrust: src/xrpld/app/tx/detail/SetTrust.cpp:34-751.
SetAccount: src/xrpld/app/tx/detail/SetAccount.cpp:63-677.
Clawback: src/xrpld/app/tx/detail/Clawback.cpp:31-292.
AMMClawback: src/xrpld/app/tx/detail/AMMClawback.cpp:36-300.
Freeze/auth helpers: include/xrpl/ledger/View.h:87-317,986-1010;
src/libxrpl/ledger/View.cpp:183-428,1657-1923,3128-3159.
Flags: include/xrpl/protocol/TxFlags.h:77-96,114-125,241,262-263;
include/xrpl/protocol/LedgerFormats.h:124-169.
Codes: include/xrpl/protocol/TER.h:87-143,166-179,214-228,244,288-362.
Amendment gating: include/xrpl/protocol/detail/transactions.macro:
305-313,406-429; src/xrpld/app/tx/detail/Transactor.h:374-437.
Consumers: src/xrpld/app/paths/detail/StepChecks.h:32-85;
CreateOffer.cpp:148-318; OfferStream.cpp:280-330;
CreateCheck.cpp:102-146; CashCheck.cpp:150-237;
Escrow.cpp:240-279,715-737; AMMCreate.cpp:96-118;
AMMDeposit.cpp:246-326; AMMWithdraw.cpp:208-252.
PayChan.cpp is not modelled: its freeze/auth absence is a
documented-only whole-file search result (see REPORT.md).
InvariantCheck.cpp:790-830,940-1030 (all under
src/xrpld/app/tx/detail/ unless a path is given).
Synthetic stdlib model only; it does not execute postfiatd code,
sign or apply a transaction, or observe any ledger. Accounts are
ordered synthetic labels ("low" < "high"); amounts are plain
numbers; amendment booleans are inputs, not live-state claims.
"""
import hashlib, json, sys

PIN = "0085a1ff885d6a446369cf73a4430f75af22be55"
QUALITY_ONE = 1_000_000_000  # include/xrpl/protocol/Quality.h:102

# TxFlags.h:115-125 (TrustSet), 78-94 (AccountSet SetFlag values),
# 241 (tfClawbackMask), 262-263 (AMMClawback)
TF = {"tfSetfAuth": 0x00010000, "tfSetNoRipple": 0x00020000,
      "tfClearNoRipple": 0x00040000, "tfSetFreeze": 0x00100000,
      "tfClearFreeze": 0x00200000, "tfSetDeepFreeze": 0x00400000,
      "tfClearDeepFreeze": 0x00800000, "tfClawTwoAssets": 0x00000001}
ASF = {"asfRequireAuth": 2, "asfNoFreeze": 6, "asfGlobalFreeze": 7,
       "asfDefaultRipple": 8, "asfAllowTrustLineClawback": 16}
# LedgerFormats.h:128-168
LSF_ACCT = {"lsfRequireAuth": 0x00040000, "lsfNoFreeze": 0x00200000,
            "lsfGlobalFreeze": 0x00400000, "lsfDefaultRipple": 0x00800000,
            "lsfAllowTrustLineClawback": 0x80000000}
LSF_LINE = {"lsfLowReserve": 0x00010000, "lsfHighReserve": 0x00020000,
            "lsfLowAuth": 0x00040000, "lsfHighAuth": 0x00080000,
            "lsfLowNoRipple": 0x00100000, "lsfHighNoRipple": 0x00200000,
            "lsfLowFreeze": 0x00400000, "lsfHighFreeze": 0x00800000,
            "lsfLowDeepFreeze": 0x02000000, "lsfHighDeepFreeze": 0x04000000}
# TER.h, implicit enumerators counted from temMALFORMED=-299 (87),
# tefFAILURE=-199 (166), terRETRY=-99 (214), tesSUCCESS=0 (244),
# explicit tec values (288-362).
CODES = {"temMALFORMED": -299, "temBAD_AMOUNT": -298,
         "temBAD_CURRENCY": -297, "temBAD_LIMIT": -293,
         "temDST_IS_SRC": -279, "temDST_NEEDED": -278,
         "temINVALID_FLAG": -276, "temDISABLED": -273,
         "tefNO_AUTH_REQUIRED": -191, "terNO_ACCOUNT": -96,
         "terNO_LINE": -94, "terOWNERS": -93, "terNO_AMM": -87,
         "tesSUCCESS": 0, "tecINSUF_RESERVE_LINE": 122,
         "tecNO_DST": 124, "tecNO_LINE_INSUF_RESERVE": 126,
         "tecNO_LINE_REDUNDANT": 127, "tecOWNERS": 132,
         "tecNO_AUTH": 134, "tecNO_LINE": 135, "tecFROZEN": 137,
         "tecNO_PERMISSION": 139, "tecNEED_MASTER_KEY": 142,
         "tecINSUFFICIENT_FUNDS": 159, "tecAMM_EMPTY": 166,
         "tecAMM_ACCOUNT": 168, "tecPSEUDO_ACCOUNT": 196,
         "tecNO_DELEGATE_PERMISSION": 198}
# Independently expected SHA-256 of the canonical JSON encoding of
# the constants tables above (pin, TF, ASF, LSF_ACCT, LSF_LINE,
# CODES, QUALITY_ONE; sort_keys, compact separators). Hardcoded so
# that changing any constant without updating this value fails the
# constants_canonical_sha256_full case instead of silently
# re-deriving a matching digest.
EXPECTED_CONSTANTS_SHA256 = (
    "e0072dead3b71807888da684d009f5d6987ca0c24d5e764749e2419b8b3c7382")

def side_flag(high, low_name, high_name):
    return LSF_LINE[high_name if high else low_name]

def compute_freeze_flags(flags, high, no_freeze, set_f, clear_f,
                         set_df, clear_df):
    """SetTrust.cpp:34-64, branch order preserved."""
    if set_f and not clear_f and not no_freeze:
        flags |= side_flag(high, "lsfLowFreeze", "lsfHighFreeze")
    elif clear_f and not set_f:
        flags &= ~side_flag(high, "lsfLowFreeze", "lsfHighFreeze")
    if set_df and not clear_df and not no_freeze:
        flags |= side_flag(high, "lsfLowDeepFreeze", "lsfHighDeepFreeze")
    elif clear_df and not set_df:
        flags &= ~side_flag(high, "lsfLowDeepFreeze", "lsfHighDeepFreeze")
    return flags

def settrust_preflight(deep_freeze_enabled=True, tx_flags=0,
                       legal_net=True, native=False, bad_currency=False,
                       limit=100, issuer_present=True):
    """SetTrust.cpp:77-128. QualityIn/Out have no range check here."""
    if not deep_freeze_enabled and tx_flags & (
            TF["tfSetDeepFreeze"] | TF["tfClearDeepFreeze"]):
        return "temINVALID_FLAG"
    if not legal_net:
        return "temBAD_AMOUNT"
    if native:
        return "temBAD_LIMIT"
    if bad_currency:
        return "temBAD_CURRENCY"
    if limit < 0:
        return "temBAD_LIMIT"
    if not issuer_present:
        return "temDST_NEEDED"
    return "tesSUCCESS"

def settrust_preclaim(account_exists=True, set_auth=False,
                      require_auth=False, self_line=False,
                      fix_self=True, self_line_exists=False,
                      dst_exists=True, disallow_incoming=False,
                      fix_disallow_v1=False, line_exists=False,
                      pseudo=None, amm_lp_zero=False,
                      amm_lp_currency_match=True,
                      deep_freeze_enabled=True, no_freeze=False,
                      set_f=False, clear_f=False, set_df=False,
                      clear_df=False, high=False, line_flags=0):
    """SetTrust.cpp:194-364, branch order preserved.

    pseudo: None, "amm", "vault_or_loanbroker", or "other".
    Destination-missing gate (featureDisallowIncoming / ammEnabled /
    featureSingleAssetVault, SetTrust.cpp:243-247) is modelled as
    always-on for the dst_exists=False case; see REPORT.md.
    """
    if not account_exists:
        return "terNO_ACCOUNT"
    if set_auth and not require_auth:
        return "tefNO_AUTH_REQUIRED"
    if self_line:
        if fix_self:
            return "temDST_IS_SRC"
        if not self_line_exists:
            return "temDST_IS_SRC"
    if not dst_exists:
        return "tecNO_DST"
    if disallow_incoming:
        if fix_disallow_v1 and line_exists:
            pass
        else:
            return "tecNO_PERMISSION"
    if pseudo == "amm":
        if line_exists:
            pass
        elif amm_lp_zero:
            return "tecAMM_EMPTY"
        elif not amm_lp_currency_match:
            return "tecNO_PERMISSION"
    elif pseudo == "vault_or_loanbroker":
        if not line_exists:
            return "tecNO_PERMISSION"
    elif pseudo == "other":
        return "tecPSEUDO_ACCOUNT"
    if deep_freeze_enabled:
        if no_freeze and (set_f or set_df):
            return "tecNO_PERMISSION"
        if (set_f or set_df) and (clear_f or clear_df):
            return "tecNO_PERMISSION"
        flags = compute_freeze_flags(line_flags if line_exists else 0,
                                     high, no_freeze, set_f, clear_f,
                                     set_df, clear_df)
        frozen = flags & side_flag(high, "lsfLowFreeze", "lsfHighFreeze")
        deep = flags & side_flag(high, "lsfLowDeepFreeze",
                                 "lsfHighDeepFreeze")
        if deep and not frozen:
            return "tecNO_PERMISSION"
    return "tesSUCCESS"

def reserve_create(owner_count, reserve_base=10, increment=2):
    """SetTrust.cpp:404-406 with Fees.h:49-52 accountReserve."""
    if owner_count < 2:
        return 0
    return reserve_base + (owner_count + 1) * increment

def settrust_create(limit=100, quality_in=None, quality_out=None,
                    set_auth=False, set_noripple=False,
                    clear_noripple=False, set_f=False, clear_f=False,
                    set_df=False, high=False, peer_default_ripple=True,
                    owner_count=0, prior_balance=100):
    """No existing line: SetTrust.cpp:696-749 + trustCreate
    View.cpp:1657-1795. Returns (ter, line_flags, owner_delta)."""
    q_in = quality_in or 0
    q_out = quality_out or 0
    if quality_out is not None and q_out == QUALITY_ONE:
        q_out = 0  # SetTrust.cpp:412-413
    if (limit == 0 and q_in == 0 and q_out == 0 and not set_auth):
        # Freeze/no-ripple flags do not defeat redundancy here.
        return ("tecNO_LINE_REDUNDANT", 0, 0)
    if prior_balance < reserve_create(owner_count):
        return ("tecNO_LINE_INSUF_RESERVE", 0, 0)
    flags = side_flag(high, "lsfLowReserve", "lsfHighReserve")
    if set_auth:
        flags |= side_flag(high, "lsfLowAuth", "lsfHighAuth")
    if set_noripple and not clear_noripple:
        flags |= side_flag(high, "lsfLowNoRipple", "lsfHighNoRipple")
    if set_f and not clear_f:
        flags |= side_flag(high, "lsfLowFreeze", "lsfHighFreeze")
    if set_df:  # passed raw, SetTrust.cpp:740 (freeze arg: 739)
        flags |= side_flag(high, "lsfLowDeepFreeze", "lsfHighDeepFreeze")
    if not peer_default_ripple:
        flags |= side_flag(not high, "lsfLowNoRipple", "lsfHighNoRipple")
    return ("tesSUCCESS", flags, 1)

def settrust_modify(high=False, balance_low=0, low_limit=0, high_limit=0,
                    new_limit=100, quality_in=None, quality_out=None,
                    low_qin=0, high_qin=0, low_qout=0, high_qout=0,
                    flags_in=0, set_auth=False, set_noripple=False,
                    clear_noripple=False, set_f=False, clear_f=False,
                    set_df=False, clear_df=False, no_freeze=False,
                    low_default_ripple=True, high_default_ripple=True,
                    fix1578=True, owner_count=0, prior_balance=100):
    """Existing line: SetTrust.cpp:456-695. balance_low is sfBalance
    (low-side terms); the acting side limit is replaced by new_limit.
    Returns (ter, flags_out, low_owner_delta, high_owner_delta,
    low_qin, high_qin, low_qout, high_qout)."""
    if high:
        high_limit = new_limit
    else:
        low_limit = new_limit
    # Quality in/out, SetTrust.cpp:496-570; QUALITY_ONE reads as 0.
    if quality_in is not None:
        if high:
            high_qin = quality_in
        else:
            low_qin = quality_in
    if quality_out is not None:
        q = 0 if quality_out == QUALITY_ONE else quality_out
        if high:
            high_qout = q
        else:
            low_qout = q
    low_qin = 0 if low_qin == QUALITY_ONE else low_qin
    high_qin = 0 if high_qin == QUALITY_ONE else high_qin
    low_qout = 0 if low_qout == QUALITY_ONE else low_qout
    high_qout = 0 if high_qout == QUALITY_ONE else high_qout
    flags = flags_in
    own_balance = -balance_low if high else balance_low
    if set_noripple and not clear_noripple:
        if own_balance >= 0:
            flags |= side_flag(high, "lsfLowNoRipple", "lsfHighNoRipple")
        elif fix1578:
            return ("tecNO_PERMISSION", flags_in, 0, 0,
                    low_qin, high_qin, low_qout, high_qout)
    elif clear_noripple and not set_noripple:
        flags &= ~side_flag(high, "lsfLowNoRipple", "lsfHighNoRipple")
    flags = compute_freeze_flags(flags, high, no_freeze, set_f, clear_f,
                                 set_df, clear_df)
    low_reserve_set = bool(
        low_qin or low_qout
        or ((flags & LSF_LINE["lsfLowNoRipple"]) == 0) != low_default_ripple
        or (flags & LSF_LINE["lsfLowFreeze"]) or low_limit
        or balance_low > 0)
    high_reserve_set = bool(
        high_qin or high_qout
        or ((flags & LSF_LINE["lsfHighNoRipple"]) == 0)
        != high_default_ripple
        or (flags & LSF_LINE["lsfHighFreeze"]) or high_limit
        or -balance_low > 0)
    low_delta = high_delta = 0
    reserve_increase = False
    if set_auth:  # OR only; no clear path, SetTrust.cpp:630-633
        flags |= side_flag(high, "lsfLowAuth", "lsfHighAuth")
    if low_reserve_set and not flags_in & LSF_LINE["lsfLowReserve"]:
        low_delta, flags = 1, flags | LSF_LINE["lsfLowReserve"]
        reserve_increase = reserve_increase or not high
    if not low_reserve_set and flags_in & LSF_LINE["lsfLowReserve"]:
        low_delta, flags = -1, flags & ~LSF_LINE["lsfLowReserve"]
    if high_reserve_set and not flags_in & LSF_LINE["lsfHighReserve"]:
        high_delta, flags = 1, flags | LSF_LINE["lsfHighReserve"]
        reserve_increase = reserve_increase or high
    if not high_reserve_set and flags_in & LSF_LINE["lsfHighReserve"]:
        high_delta, flags = -1, flags & ~LSF_LINE["lsfHighReserve"]
    if not low_reserve_set and not high_reserve_set:
        ter = "tesSUCCESS:trustDelete"
    elif reserve_increase and prior_balance < reserve_create(owner_count):
        ter = "tecINSUF_RESERVE_LINE"
    else:
        ter = "tesSUCCESS"
    return (ter, flags, low_delta, high_delta,
            low_qin, high_qin, low_qout, high_qout)

def is_global_frozen(issuer_is_xrp=False, issuer_exists=True,
                     global_freeze=False):
    """View.cpp:183-191."""
    if issuer_is_xrp or not issuer_exists:
        return False
    return global_freeze

def is_frozen(currency_is_xrp=False, global_freeze=False,
              issuer_eq_account=False, line_flags=None,
              issuer_high=True):
    """View.cpp:248-270: global, then issuer-side freeze flag."""
    if currency_is_xrp:
        return False
    if global_freeze:
        return True
    if not issuer_eq_account and line_flags is not None:
        return bool(line_flags & side_flag(issuer_high, "lsfLowFreeze",
                                           "lsfHighFreeze"))
    return False

def is_deep_frozen(currency_is_xrp=False, issuer_eq_account=False,
                   line_flags=None):
    """View.cpp:351-374: either side's deep-freeze flag."""
    if currency_is_xrp or issuer_eq_account or line_flags is None:
        return False
    return bool(line_flags & (LSF_LINE["lsfLowDeepFreeze"]
                              | LSF_LINE["lsfHighDeepFreeze"]))

def is_individual_frozen(currency_is_xrp=False, issuer_eq_account=False,
                         line_flags=None, issuer_high=True):
    """View.cpp:215-232: issuer-side freeze flag only, no global."""
    if currency_is_xrp or issuer_eq_account or line_flags is None:
        return False
    return bool(line_flags & side_flag(issuer_high, "lsfLowFreeze",
                                       "lsfHighFreeze"))

def holds_terms(balance=0, line_flags=None, issuer_high=True,
                global_freeze=False, zero_if_frozen=True,
                issuer_eq_account=False):
    """accountHolds IOU branch in holder terms: View.cpp:388-440
    (getLineIfUsable: fhZERO_IF_FROZEN zeroes a line that isFrozen
    or isDeepFrozen; fhIGNORE_FREEZE returns the signed balance),
    481-510. A missing line reads zero. Freeze state is derived
    here from line_flags/global_freeze, not passed in precomputed."""
    if line_flags is None:
        return 0
    if zero_if_frozen and (
            is_frozen(global_freeze=global_freeze,
                      issuer_eq_account=issuer_eq_account,
                      line_flags=line_flags, issuer_high=issuer_high)
            or is_deep_frozen(issuer_eq_account=issuer_eq_account,
                              line_flags=line_flags)):
        return 0
    return balance

def account_holds(balance_low=0, account_high=False, line_exists=True,
                  zero_if_frozen=True, frozen=False, deep_frozen=False):
    """View.cpp:387-428,461-499 (IOU branch)."""
    if not line_exists:
        return 0
    if zero_if_frozen and (frozen or deep_frozen):
        return 0
    return -balance_low if account_high else balance_low

def check_freeze_step(dst_global_freeze=False, line_flags=None,
                      dst_high=True):
    """paths/detail/StepChecks.h:32-64 (payment path step)."""
    if dst_global_freeze:
        return "terNO_LINE"
    if line_flags is not None:
        if line_flags & side_flag(dst_high, "lsfLowFreeze",
                                  "lsfHighFreeze"):
            return "terNO_LINE"
        if line_flags & (LSF_LINE["lsfLowDeepFreeze"]
                         | LSF_LINE["lsfHighDeepFreeze"]):
            return "terNO_LINE"
    return "tesSUCCESS"

def require_auth(is_xrp=False, issuer_eq_account=False, line_flags=None,
                 require_auth_flag=False, account_high=True,
                 strong=False):
    """View.cpp:3128-3159. Auth flag sits on the issuer's side:
    account above issuer checks lsfLowAuth, else lsfHighAuth."""
    if is_xrp or issuer_eq_account:
        return "tesSUCCESS"
    if line_flags is None and strong:
        return "tecNO_LINE"
    if require_auth_flag:
        if line_flags is not None:
            flag = (LSF_LINE["lsfLowAuth"] if account_high
                    else LSF_LINE["lsfHighAuth"])
            return "tesSUCCESS" if line_flags & flag else "tecNO_AUTH"
        return "tecNO_LINE"
    return "tesSUCCESS"

def accountset_preflight(set_flag=0, clear_flag=0, set_require_auth=False,
                         clear_require_auth=False):
    """SetAccount.cpp:69-100 (auth-relevant branches)."""
    if set_flag and set_flag == clear_flag:
        return "temINVALID_FLAG"
    if set_require_auth and clear_require_auth:
        return "temINVALID_FLAG"
    return "tesSUCCESS"

def accountset_preclaim(flags_in=0, set_flag=0, clear_flag=0,
                        owner_dir_empty=True, retry=False,
                        clawback_enabled=True):
    """SetAccount.cpp:247-309, branch order preserved. No branch
    in preclaim reads clear_flag: only setting RequireAuth (268-275)
    and, under featureClawback, setting AllowTrustLineClawback /
    NoFreeze (280-306) are checked, so clearing a flag cannot fail
    here on owner-directory or conflict grounds."""
    set_require_auth = set_flag == ASF["asfRequireAuth"]
    if set_require_auth and not flags_in & LSF_ACCT["lsfRequireAuth"]:
        if not owner_dir_empty:
            return "terOWNERS" if retry else "tecOWNERS"
    if clawback_enabled:
        if set_flag == ASF["asfAllowTrustLineClawback"]:
            if flags_in & LSF_ACCT["lsfNoFreeze"]:
                return "tecNO_PERMISSION"
            if not owner_dir_empty:
                return "tecOWNERS"
        elif set_flag == ASF["asfNoFreeze"]:
            if flags_in & LSF_ACCT["lsfAllowTrustLineClawback"]:
                return "tecNO_PERMISSION"
    return "tesSUCCESS"

def accountset_apply(flags_in=0, set_flag=0, clear_flag=0,
                     sig_master=True, clawback_enabled=True):
    """SetAccount.cpp:354-375,443-474,661-667 (auth/freeze/clawback
    branches only). Returns (ter, flags_out). Note the absent
    branches: no clear for asfNoFreeze or asfAllowTrustLineClawback."""
    flags = flags_in
    if set_flag == ASF["asfRequireAuth"] and not flags & LSF_ACCT["lsfRequireAuth"]:
        flags |= LSF_ACCT["lsfRequireAuth"]
    if clear_flag == ASF["asfRequireAuth"] and flags & LSF_ACCT["lsfRequireAuth"]:
        flags &= ~LSF_ACCT["lsfRequireAuth"]
    if set_flag == ASF["asfNoFreeze"]:
        if not sig_master and not flags_in & 0x00100000:  # lsfDisableMaster
            return ("tecNEED_MASTER_KEY", flags_in)
        flags |= LSF_ACCT["lsfNoFreeze"]
    if set_flag == ASF["asfGlobalFreeze"]:
        flags |= LSF_ACCT["lsfGlobalFreeze"]
    if (set_flag != ASF["asfGlobalFreeze"]
            and clear_flag == ASF["asfGlobalFreeze"]
            and not flags & LSF_ACCT["lsfNoFreeze"]):
        flags &= ~LSF_ACCT["lsfGlobalFreeze"]
    if clawback_enabled and set_flag == ASF["asfAllowTrustLineClawback"]:
        flags |= LSF_ACCT["lsfAllowTrustLineClawback"]
    return ("tesSUCCESS", flags)

def accountset_clear_clawback_combined(
        flags_in=0, owner_dir_empty=True, trust_lines_exist=False,
        clawback_enabled=True):
    """ClearFlag=asfAllowTrustLineClawback end to end:
    SetAccount.cpp:247-309 (preclaim: no clear branch, so a
    nonempty owner directory / existing trust lines cannot fail
    it) then 661-667 (apply: only the set branch exists, so the
    flag is left exactly as it was). trust_lines_exist is carried
    state, not a branch input: preclaim reads only dirIsEmpty.
    Returns (preclaim_ter, apply_ter, flags_out, trust_lines_exist);
    apply is not reached when preclaim fails."""
    pre = accountset_preclaim(
        flags_in=flags_in, set_flag=0,
        clear_flag=ASF["asfAllowTrustLineClawback"],
        owner_dir_empty=owner_dir_empty,
        clawback_enabled=clawback_enabled)
    if pre != "tesSUCCESS":
        return (pre, pre, flags_in, trust_lines_exist)
    ter, flags = accountset_apply(
        flags_in=flags_in, set_flag=0,
        clear_flag=ASF["asfAllowTrustLineClawback"],
        clawback_enabled=clawback_enabled)
    return (pre, ter, flags, trust_lines_exist)

def clawback_preflight_iou(holder_field=False, issuer_eq_holder=False,
                           is_xrp=False, amount=10):
    """Clawback.cpp:35-52. The amount's issuer field is the holder."""
    if holder_field:
        return "temMALFORMED"
    if issuer_eq_holder or is_xrp or amount <= 0:
        return "temBAD_AMOUNT"
    return "tesSUCCESS"

def clawback_preclaim(issuer_exists=True, holder_exists=True,
                      single_asset_vault=False, holder_pseudo=False,
                      holder_amm=False, allow_clawback=True,
                      no_freeze=False, line_exists=True,
                      balance_low=50, issuer_high=True, holds=50):
    """Clawback.cpp:105-156,194-221, branch order preserved.
    balance_low is sfBalance; holds is accountHolds(fhIGNORE_FREEZE)
    in holder terms."""
    if not issuer_exists or not holder_exists:
        return "terNO_ACCOUNT"
    if single_asset_vault and holder_pseudo:
        return "tecPSEUDO_ACCOUNT"
    if holder_amm:
        return "tecAMM_ACCOUNT"
    if not allow_clawback or no_freeze:
        return "tecNO_PERMISSION"
    if not line_exists:
        return "tecNO_LINE"
    # Positive sfBalance: low side holds; issuer must be high.
    if balance_low > 0 and not issuer_high:
        return "tecNO_PERMISSION"
    if balance_low < 0 and issuer_high:
        return "tecNO_PERMISSION"
    if holds <= 0:
        return "tecINSUFFICIENT_FUNDS"
    return "tesSUCCESS"

def clawback_apply(amount=10, spendable=50):
    """Clawback.cpp:227-256: rippleCredit(min(spendable, amount)),
    freeze ignored via fhIGNORE_FREEZE. Returns amount moved."""
    return min(spendable, amount)

def clawback_end_to_end(amount=80, balance_low=50, issuer_high=True,
                        line_flags=0, global_freeze=False,
                        allow_clawback=True, no_freeze=False,
                        issuer_exists=True, holder_exists=True,
                        single_asset_vault=False, holder_pseudo=False,
                        holder_amm=False):
    """IOU clawback preclaim+apply composed: Clawback.cpp:105-156,
    194-221 (preclaim) and 227-256 (apply). Spendable is computed
    inside the model from the line's freeze state via holds_terms
    with fhIGNORE_FREEZE (Clawback.cpp:146-153,241-247), so a
    frozen, deep-frozen, or globally frozen balance is still
    spendable for clawback; the fhZERO_IF_FROZEN reading is also
    returned to show what freeze would otherwise zero.
    Returns (ter, amount_moved, spendable_ignore_freeze,
    holds_zero_if_frozen)."""
    holder_high = not issuer_high
    holder_balance = -balance_low if holder_high else balance_low
    spendable = holds_terms(holder_balance, line_flags=line_flags,
                            issuer_high=issuer_high,
                            global_freeze=global_freeze,
                            zero_if_frozen=False)
    zero_if_frozen = holds_terms(holder_balance, line_flags=line_flags,
                                 issuer_high=issuer_high,
                                 global_freeze=global_freeze,
                                 zero_if_frozen=True)
    ter = clawback_preclaim(
        issuer_exists=issuer_exists, holder_exists=holder_exists,
        single_asset_vault=single_asset_vault,
        holder_pseudo=holder_pseudo, holder_amm=holder_amm,
        allow_clawback=allow_clawback, no_freeze=no_freeze,
        line_exists=line_flags is not None, balance_low=balance_low,
        issuer_high=issuer_high, holds=spendable)
    if ter != "tesSUCCESS":
        return (ter, 0, spendable, zero_if_frozen)
    return (ter, clawback_apply(amount=amount, spendable=spendable),
            spendable, zero_if_frozen)

def ammclawback_preflight(issuer_eq_holder=False, asset_is_xrp=False,
                          two_assets=False, second_issuer_same=True,
                          asset_issuer_is_caller=True,
                          amount_issue_match=True, amount=10):
    """AMMClawback.cpp:42-90, branch order preserved."""
    if issuer_eq_holder:
        return "temMALFORMED"
    if asset_is_xrp:
        return "temMALFORMED"
    if two_assets and not second_issuer_same:
        return "temINVALID_FLAG"
    if not asset_issuer_is_caller:
        return "temMALFORMED"
    if amount is not None and not amount_issue_match:
        return "temBAD_AMOUNT"
    if amount is not None and amount <= 0:
        return "temBAD_AMOUNT"
    return "tesSUCCESS"

def ammclawback_preclaim(issuer_exists=True, holder_exists=True,
                         amm_exists=True, allow_clawback=True,
                         no_freeze=False):
    """AMMClawback.cpp:92-120."""
    if not issuer_exists or not holder_exists:
        return "terNO_ACCOUNT"
    if not amm_exists:
        return "terNO_AMM"
    if not allow_clawback or no_freeze:
        return "tecNO_PERMISSION"
    return "tesSUCCESS"

def tx_amendment_gate(tx_type, enabled):
    """transactions.macro:305-313,408-429 + Transactor.h:413-424:
    ttCLAWBACK needs featureClawback, ttAMM_CLAWBACK needs
    featureAMMClawback, ttTRUST_SET has no feature (uint256{})."""
    needed = {"TrustSet": None, "Clawback": "featureClawback",
              "AMMClawback": "featureAMMClawback"}[tx_type]
    if needed and not enabled.get(needed, False):
        return "temDISABLED"
    return "tesSUCCESS"

def invariant_frozen_transfer(global_freeze=False, deep=False,
                              freeze=False, sender_side=True,
                              issuer_only_flow=False, amm_line=False,
                              override_privilege=False, enforce=True):
    """InvariantCheck.cpp:940-1030, simplified to its decision:
    returns True when the transfer is allowed."""
    if issuer_only_flow:
        return True
    frozen = global_freeze or deep or (freeze and sender_side)
    if not frozen:
        return True
    if (not amm_line or global_freeze) and override_privilege:
        return True
    return not enforce

def delegate_settrust(permission=None, tx_flags=0, quality_present=False,
                      line_exists=True, limit_changed=False):
    """SetTrust.cpp:131-192 granular-permission branch."""
    if tx_flags & ~(TF["tfSetfAuth"] | TF["tfSetFreeze"]
                    | TF["tfClearFreeze"]):
        return "tecNO_DELEGATE_PERMISSION"
    if quality_present or not line_exists or limit_changed:
        return "tecNO_DELEGATE_PERMISSION"
    needed = [(TF["tfSetfAuth"], "TrustlineAuthorize"),
              (TF["tfSetFreeze"], "TrustlineFreeze"),
              (TF["tfClearFreeze"], "TrustlineUnfreeze")]
    for flag, name in needed:
        if tx_flags & flag and permission != name:
            return "tecNO_DELEGATE_PERMISSION"
    return "tesSUCCESS"

# Freeze/authorization consumers. Each function reproduces only the
# cited freeze/auth branches of one consumer, in source order, from
# line flags, account order, and global-freeze state; unrelated
# branches (fees, expiry, balances beyond the cited funds read) are
# out of scope. "<x>_high" means account x's ID exceeds the
# issuer's, so the issuer-side flag is the low flag and vice versa.

def offer_create_preclaim(pays_global=False, gets_global=False,
                          gets_balance=50, gets_line_flags=0,
                          gets_account_high=False):
    """CreateOffer.cpp:171-184: either issuer globally frozen
    tecFROZEN, then taker-gets funds under fhZERO_IF_FROZEN <= 0
    tecUNFUNDED_OFFER."""
    if pays_global or gets_global:
        return "tecFROZEN"
    funds = holds_terms(gets_balance, line_flags=gets_line_flags,
                        issuer_high=not gets_account_high,
                        global_freeze=gets_global)
    if funds <= 0:
        return "tecUNFUNDED_OFFER"
    return "tesSUCCESS"

def offer_accept_asset(issuer_exists=True, retry=False,
                       issuer_eq_account=False, deposit_preauth=False,
                       require_auth_flag=False, line_flags=None,
                       account_high=True):
    """CreateOffer.cpp:233-318 checkAcceptAsset, branch order
    preserved: missing issuer, own issuance under
    featureDepositPreauth, RequireAuth line/auth, own issuance,
    missing line, either-side deep freeze tecFROZEN. A normal
    freeze alone does not block accepting."""
    if not issuer_exists:
        return "terNO_ACCOUNT" if retry else "tecNO_ISSUER"
    if deposit_preauth and issuer_eq_account:
        return "tesSUCCESS"
    if require_auth_flag:
        if line_flags is None:
            return "terNO_LINE" if retry else "tecNO_LINE"
        auth = (LSF_LINE["lsfLowAuth"] if account_high
                else LSF_LINE["lsfHighAuth"])
        if not line_flags & auth:
            return "terNO_AUTH" if retry else "tecNO_AUTH"
    if issuer_eq_account:
        return "tesSUCCESS"
    if line_flags is None:
        return "tesSUCCESS"
    if line_flags & (LSF_LINE["lsfLowDeepFreeze"]
                     | LSF_LINE["lsfHighDeepFreeze"]):
        return "tecFROZEN"
    return "tesSUCCESS"

def offer_stream_action(line_flags=None, owner_eq_issuer=False,
                        owner_balance=50, owner_account_high=False,
                        global_freeze=False):
    """OfferStream.cpp:280-330: a resting offer whose owner is
    deep frozen on the input issue is removed; owner funds are
    then read under fhZERO_IF_FROZEN for the unfunded check."""
    if is_deep_frozen(issuer_eq_account=owner_eq_issuer,
                      line_flags=line_flags):
        return "remove_offer"
    funds = holds_terms(owner_balance, line_flags=line_flags,
                        issuer_high=not owner_account_high,
                        global_freeze=global_freeze)
    if funds <= 0:
        return "unfunded_owner_funds_zero"
    return "keep_offer"

def check_create_preclaim(global_frozen=False, src_eq_issuer=False,
                          src_line_flags=None, src_high=False,
                          dst_eq_issuer=False, dst_line_flags=None,
                          dst_high=True):
    """CreateCheck.cpp:102-146 (non-native SendMax): global freeze
    tecFROZEN; issuer-side freeze on the creator's line tecFROZEN;
    destination-side freeze on the destination's line tecFROZEN.
    Only the named normal-freeze flags are read; a missing line
    is allowed."""
    if global_frozen:
        return "tecFROZEN"
    if not src_eq_issuer and src_line_flags is not None:
        flag = (LSF_LINE["lsfLowFreeze"] if src_high
                else LSF_LINE["lsfHighFreeze"])
        if src_line_flags & flag:
            return "tecFROZEN"
    if not dst_eq_issuer and dst_line_flags is not None:
        flag = (LSF_LINE["lsfHighFreeze"] if dst_high
                else LSF_LINE["lsfLowFreeze"])
        if dst_line_flags & flag:
            return "tecFROZEN"
    return "tesSUCCESS"

def check_cash_preclaim(value=10, owner_balance=50, owner_line_flags=0,
                        owner_high=False, dst_eq_issuer=False,
                        dst_line_flags=0, dst_high=True,
                        issuer_exists=True, require_auth_flag=False,
                        makes_trust_line=False, global_freeze=False):
    """CashCheck.cpp:150-237, branch order preserved: owner funds
    under fhZERO_IF_FROZEN short of value tecPATH_PARTIAL, then
    (issuer != destination) missing destination line tecNO_LINE
    unless featureCheckCashMakesTrustLine, missing issuer
    tecNO_ISSUER, RequireAuth tecNO_AUTH, destination isFrozen
    tecFROZEN. Deep freeze on the destination line alone does
    not trigger the isFrozen branch."""
    available = holds_terms(owner_balance, line_flags=owner_line_flags,
                            issuer_high=not owner_high,
                            global_freeze=global_freeze)
    if value > available:
        return "tecPATH_PARTIAL"
    if not dst_eq_issuer:
        if dst_line_flags is None and not makes_trust_line:
            return "tecNO_LINE"
        if not issuer_exists:
            return "tecNO_ISSUER"
        if require_auth_flag:
            if dst_line_flags is None:
                return "tecNO_AUTH"
            auth = (LSF_LINE["lsfLowAuth"] if dst_high
                    else LSF_LINE["lsfHighAuth"])
            if not dst_line_flags & auth:
                return "tecNO_AUTH"
        if is_frozen(global_freeze=global_freeze,
                     line_flags=dst_line_flags,
                     issuer_high=not dst_high):
            return "tecFROZEN"
    return "tesSUCCESS"

def escrow_create_iou(amount=10, account_balance=50,
                      account_line_flags=0, account_high=False,
                      dest_line_flags=0, dest_high=True,
                      require_auth_flag=False, global_freeze=False):
    """Escrow.cpp:240-279 (IOU create, after the line-existence and
    balance-sign branches at 224-238): requireAuth account then
    destination, isFrozen account then destination tecFROZEN,
    spendable under fhIGNORE_FREEZE below amount
    tecINSUFFICIENT_FUNDS. Deep freeze alone triggers neither
    isFrozen branch in this preclaim."""
    for line_flags, high in ((account_line_flags, account_high),
                             (dest_line_flags, dest_high)):
        ter = require_auth(line_flags=line_flags,
                           require_auth_flag=require_auth_flag,
                           account_high=high)
        if ter != "tesSUCCESS":
            return ter
    for line_flags, high in ((account_line_flags, account_high),
                             (dest_line_flags, dest_high)):
        if is_frozen(global_freeze=global_freeze,
                     line_flags=line_flags, issuer_high=not high):
            return "tecFROZEN"
    spendable = holds_terms(account_balance,
                            line_flags=account_line_flags,
                            issuer_high=not account_high,
                            global_freeze=global_freeze,
                            zero_if_frozen=False)
    if spendable <= 0 or spendable < amount:
        return "tecINSUFFICIENT_FUNDS"
    return "tesSUCCESS"

def escrow_finish_iou(dest_line_flags=0, dest_high=True,
                      require_auth_flag=False, issuer_eq_dest=False):
    """Escrow.cpp:715-737 (IOU finish helper): issuer ==
    destination passes, then requireAuth destination, then
    isDeepFrozen destination tecFROZEN. A normal freeze alone
    does not block finishing."""
    if issuer_eq_dest:
        return "tesSUCCESS"
    ter = require_auth(line_flags=dest_line_flags,
                       require_auth_flag=require_auth_flag,
                       account_high=dest_high)
    if ter != "tesSUCCESS":
        return ter
    if is_deep_frozen(line_flags=dest_line_flags):
        return "tecFROZEN"
    return "tesSUCCESS"

def _amm_asset_auth_frozen(assets):
    """Shared AMM asset loop shape: assets are (line_flags,
    account_high, require_auth_flag, global_freeze) tuples."""
    for line_flags, high, auth_flag, _ in assets:
        ter = require_auth(line_flags=line_flags,
                           require_auth_flag=auth_flag,
                           account_high=high)
        if ter != "tesSUCCESS":
            return ter
    return None

def amm_create_preclaim(assets):
    """AMMCreate.cpp:96-118: requireAuth for both assets first,
    then isFrozen on either asset tecFROZEN."""
    ter = _amm_asset_auth_frozen(assets)
    if ter is not None:
        return ter
    for line_flags, high, _, global_freeze in assets:
        if is_frozen(global_freeze=global_freeze,
                     line_flags=line_flags, issuer_high=not high):
            return "tecFROZEN"
    return "tesSUCCESS"

def amm_deposit_pool_gate(clawback_enabled, assets):
    """AMMDeposit.cpp:246-275: only under featureAMMClawback,
    per pool asset requireAuth then isFrozen(account) tecFROZEN,
    asset by asset. With the feature off this gate is skipped."""
    if not clawback_enabled:
        return "tesSUCCESS"
    for line_flags, high, auth_flag, global_freeze in assets:
        ter = require_auth(line_flags=line_flags,
                           require_auth_flag=auth_flag,
                           account_high=high)
        if ter != "tesSUCCESS":
            return ter
        if is_frozen(global_freeze=global_freeze,
                     line_flags=line_flags, issuer_high=not high):
            return "tecFROZEN"
    return "tesSUCCESS"

def amm_deposit_amount(amm_line_flags=0, amm_high=False,
                       account_line_flags=0, account_high=True,
                       require_auth_flag=False, global_freeze=False):
    """AMMDeposit.cpp:281-326 checkAmount freeze/auth branches:
    requireAuth(account), isFrozen(AMM account) tecFROZEN,
    isIndividualFrozen(account) tecFROZEN."""
    ter = require_auth(line_flags=account_line_flags,
                       require_auth_flag=require_auth_flag,
                       account_high=account_high)
    if ter != "tesSUCCESS":
        return ter
    if is_frozen(global_freeze=global_freeze,
                 line_flags=amm_line_flags, issuer_high=not amm_high):
        return "tecFROZEN"
    if is_individual_frozen(line_flags=account_line_flags,
                            issuer_high=not account_high):
        return "tecFROZEN"
    return "tesSUCCESS"

def amm_withdraw_amount(amount=10, balance=50, amm_line_flags=0,
                        amm_high=False, account_line_flags=0,
                        account_high=True, require_auth_flag=False,
                        global_freeze=False):
    """AMMWithdraw.cpp:208-245 checkAmount: amount over balance
    tecAMM_BALANCE first, then requireAuth(account),
    isFrozen(AMM account) tecFROZEN, isIndividualFrozen(account)
    tecFROZEN."""
    if amount > balance:
        return "tecAMM_BALANCE"
    return amm_deposit_amount(
        amm_line_flags=amm_line_flags, amm_high=amm_high,
        account_line_flags=account_line_flags,
        account_high=account_high, require_auth_flag=require_auth_flag,
        global_freeze=global_freeze)

def main():
    cases = []
    def case(name, got, expected):
        cases.append({"case": name, "expected": expected, "got": got,
                      "pass": got == expected})

    L, H = LSF_LINE, LSF_ACCT
    case("flag_constants",
         [TF[k] for k in sorted(TF)] + [ASF[k] for k in sorted(ASF)]
         + [H[k] for k in sorted(H)] + [L[k] for k in sorted(L)],
         [0x00000001, 0x00800000, 0x00200000, 0x00040000, 0x00400000,
          0x00100000, 0x00020000, 0x00010000]
         + [16, 8, 7, 6, 2]
         + [0x80000000, 0x00800000, 0x00400000, 0x00200000, 0x00040000]
         + [0x00080000, 0x04000000, 0x00800000, 0x00200000, 0x00020000,
            0x00040000, 0x02000000, 0x00400000, 0x00100000, 0x00010000])
    case("settrust_preflight_order",
         [settrust_preflight(deep_freeze_enabled=False,
                             tx_flags=TF["tfSetDeepFreeze"], limit=-1),
          settrust_preflight(deep_freeze_enabled=False,
                             tx_flags=TF["tfClearDeepFreeze"]),
          settrust_preflight(legal_net=False, native=True),
          settrust_preflight(native=True, bad_currency=True),
          settrust_preflight(bad_currency=True, limit=-1),
          settrust_preflight(limit=-1, issuer_present=False),
          settrust_preflight(issuer_present=False),
          settrust_preflight(limit=0)],
         ["temINVALID_FLAG", "temINVALID_FLAG", "temBAD_AMOUNT",
          "temBAD_LIMIT", "temBAD_CURRENCY", "temBAD_LIMIT",
          "temDST_NEEDED", "tesSUCCESS"])
    case("settrust_preclaim_auth_self_dst",
         [settrust_preclaim(account_exists=False),
          settrust_preclaim(set_auth=True, require_auth=False),
          settrust_preclaim(set_auth=True, require_auth=True),
          settrust_preclaim(self_line=True, fix_self=True),
          settrust_preclaim(self_line=True, fix_self=False),
          settrust_preclaim(self_line=True, fix_self=False,
                            self_line_exists=True),
          settrust_preclaim(dst_exists=False),
          settrust_preclaim(disallow_incoming=True),
          settrust_preclaim(disallow_incoming=True, fix_disallow_v1=True,
                            line_exists=True),
          settrust_preclaim(disallow_incoming=True, fix_disallow_v1=True)],
         ["terNO_ACCOUNT", "tefNO_AUTH_REQUIRED", "tesSUCCESS",
          "temDST_IS_SRC", "temDST_IS_SRC", "tesSUCCESS", "tecNO_DST",
          "tecNO_PERMISSION", "tesSUCCESS", "tecNO_PERMISSION"])
    case("settrust_preclaim_pseudo_dst",
         [settrust_preclaim(pseudo="amm", amm_lp_zero=True),
          settrust_preclaim(pseudo="amm", amm_lp_currency_match=False),
          settrust_preclaim(pseudo="amm"),
          settrust_preclaim(pseudo="amm", line_exists=True,
                            amm_lp_zero=True),
          settrust_preclaim(pseudo="vault_or_loanbroker"),
          settrust_preclaim(pseudo="vault_or_loanbroker",
                            line_exists=True),
          settrust_preclaim(pseudo="other")],
         ["tecAMM_EMPTY", "tecNO_PERMISSION", "tesSUCCESS", "tesSUCCESS",
          "tecNO_PERMISSION", "tesSUCCESS", "tecPSEUDO_ACCOUNT"])
    case("settrust_preclaim_freeze_invariants",
         [settrust_preclaim(no_freeze=True, set_f=True),
          settrust_preclaim(no_freeze=True, set_df=True, set_f=True),
          settrust_preclaim(set_f=True, clear_f=True),
          settrust_preclaim(set_df=True, clear_f=True),
          settrust_preclaim(set_df=True),  # deep without freeze, no line
          settrust_preclaim(set_df=True, set_f=True),
          settrust_preclaim(line_exists=True, clear_f=True,
                            line_flags=L["lsfLowFreeze"]
                            | L["lsfLowDeepFreeze"]),
          settrust_preclaim(line_exists=True, clear_f=True,
                            clear_df=True,
                            line_flags=L["lsfLowFreeze"]
                            | L["lsfLowDeepFreeze"]),
          settrust_preclaim(line_exists=True, set_df=True,
                            line_flags=L["lsfLowFreeze"]),
          settrust_preclaim(deep_freeze_enabled=False, no_freeze=True,
                            set_f=True)],  # invariant block gated off
         ["tecNO_PERMISSION", "tecNO_PERMISSION", "tecNO_PERMISSION",
          "tecNO_PERMISSION", "tecNO_PERMISSION", "tesSUCCESS",
          "tecNO_PERMISSION", "tesSUCCESS", "tesSUCCESS", "tesSUCCESS"])
    case("settrust_deep_freeze_existing_unfrozen",
         # Existing line, acting side unfrozen (not the no-line
         # case): preclaim invariant SetTrust.cpp:333-359 projects
         # computeFreezeFlags over the current flags, so deep
         # freeze alone fails and freeze+deep together passes;
         # apply then sets both bits (592-599) and the freeze bit
         # keeps the side reserve-counted (611-620) even at a zero
         # limit, so the line is not deleted (672-677).
         [settrust_preclaim(line_exists=True, set_df=True,
                            line_flags=L["lsfLowReserve"]),
          settrust_preclaim(line_exists=True, set_f=True, set_df=True,
                            line_flags=L["lsfLowReserve"]),
          settrust_preclaim(line_exists=True, high=True, set_df=True,
                            line_flags=L["lsfHighReserve"]),
          settrust_preclaim(line_exists=True, high=True, set_f=True,
                            set_df=True,
                            line_flags=L["lsfHighReserve"]),
          settrust_modify(new_limit=0, set_f=True, set_df=True,
                          flags_in=L["lsfLowReserve"])[0:4],
          settrust_modify(new_limit=0, high=True, set_f=True,
                          set_df=True,
                          flags_in=L["lsfHighReserve"])[0:4],
          # Deep freeze alone on an already frozen existing line:
          # passes preclaim, apply adds only the deep bit.
          settrust_preclaim(line_exists=True, set_df=True,
                            line_flags=L["lsfLowFreeze"]
                            | L["lsfLowReserve"]),
          settrust_modify(new_limit=100, set_df=True,
                          flags_in=L["lsfLowFreeze"]
                          | L["lsfLowReserve"])[0:4]],
         ["tecNO_PERMISSION", "tesSUCCESS", "tecNO_PERMISSION",
          "tesSUCCESS",
          ("tesSUCCESS", L["lsfLowFreeze"] | L["lsfLowDeepFreeze"]
           | L["lsfLowReserve"], 0, 0),
          ("tesSUCCESS", L["lsfHighFreeze"] | L["lsfHighDeepFreeze"]
           | L["lsfHighReserve"], 0, 0),
          "tesSUCCESS",
          ("tesSUCCESS", L["lsfLowFreeze"] | L["lsfLowDeepFreeze"]
           | L["lsfLowReserve"], 0, 0)])
    case("compute_freeze_flags",
         [compute_freeze_flags(0, False, False, True, False, True, False),
          compute_freeze_flags(0, True, False, True, False, False, False),
          compute_freeze_flags(L["lsfLowFreeze"], False, False,
                               False, True, False, False),
          compute_freeze_flags(0, False, True, True, False, True, False),
          compute_freeze_flags(L["lsfLowFreeze"], False, True,
                               False, True, False, False),
          compute_freeze_flags(0, False, False, True, True, True, True)],
         [L["lsfLowFreeze"] | L["lsfLowDeepFreeze"], L["lsfHighFreeze"],
          0, 0, 0, 0])
    case("settrust_create_line_flags",
         [settrust_create(limit=100),
          settrust_create(limit=100, high=True, set_auth=True,
                          set_noripple=True, set_f=True, set_df=True),
          settrust_create(limit=100, peer_default_ripple=False),
          settrust_create(limit=100, high=True,
                          peer_default_ripple=False),
          settrust_create(limit=0, set_auth=True)],
         [("tesSUCCESS", L["lsfLowReserve"], 1),
          ("tesSUCCESS", L["lsfHighReserve"] | L["lsfHighAuth"]
           | L["lsfHighNoRipple"] | L["lsfHighFreeze"]
           | L["lsfHighDeepFreeze"], 1),
          ("tesSUCCESS", L["lsfLowReserve"] | L["lsfHighNoRipple"], 1),
          ("tesSUCCESS", L["lsfHighReserve"] | L["lsfLowNoRipple"], 1),
          ("tesSUCCESS", L["lsfLowReserve"] | L["lsfLowAuth"], 1)])
    case("settrust_create_redundant",
         [settrust_create(limit=0),
          settrust_create(limit=0, set_f=True),  # freeze, no line
          settrust_create(limit=0, set_noripple=True),
          settrust_create(limit=0, quality_out=QUALITY_ONE),
          settrust_create(limit=0, quality_in=5)[0],
          settrust_create(limit=0, quality_out=5)[0]],
         [("tecNO_LINE_REDUNDANT", 0, 0), ("tecNO_LINE_REDUNDANT", 0, 0),
          ("tecNO_LINE_REDUNDANT", 0, 0), ("tecNO_LINE_REDUNDANT", 0, 0),
          "tesSUCCESS", "tesSUCCESS"])
    case("reserve_create_formula",
         [reserve_create(n) for n in (0, 1, 2, 3, 10)],
         [0, 0, 16, 18, 32])
    case("settrust_create_insufficient_reserve",
         [settrust_create(limit=100, owner_count=2, prior_balance=15),
          settrust_create(limit=100, owner_count=2, prior_balance=16)[0],
          settrust_create(limit=100, owner_count=1, prior_balance=0)[0]],
         [("tecNO_LINE_INSUF_RESERVE", 0, 0), "tesSUCCESS", "tesSUCCESS"])
    case("settrust_modify_quality",
         [settrust_modify(new_limit=100, quality_in=7)[4:],
          settrust_modify(new_limit=100, high=True, quality_in=7)[4:],
          settrust_modify(new_limit=100, quality_in=0, low_qin=7)[4:],
          settrust_modify(new_limit=100, quality_out=QUALITY_ONE,
                          low_qout=7)[4:],
          settrust_modify(new_limit=100, low_qin=QUALITY_ONE)[4:]],
         [(7, 0, 0, 0), (0, 7, 0, 0), (0, 0, 0, 0), (0, 0, 0, 0),
          (0, 0, 0, 0)])
    case("settrust_modify_noripple",
         [settrust_modify(new_limit=100, set_noripple=True,
                          balance_low=5)[0:2],
          settrust_modify(new_limit=100, set_noripple=True,
                          balance_low=-5)[0],
          settrust_modify(new_limit=100, set_noripple=True,
                          balance_low=-5, fix1578=False)[0:2],
          settrust_modify(new_limit=100, clear_noripple=True,
                          flags_in=L["lsfLowNoRipple"]
                          | L["lsfLowReserve"])[0:2],
          settrust_modify(new_limit=100, set_noripple=True,
                          clear_noripple=True)[0:2]],
         [("tesSUCCESS", L["lsfLowNoRipple"] | L["lsfLowReserve"]),
          "tecNO_PERMISSION",
          ("tesSUCCESS", L["lsfLowReserve"] | L["lsfHighReserve"]),
          ("tesSUCCESS", L["lsfLowReserve"]),
          ("tesSUCCESS", L["lsfLowReserve"])])
    case("settrust_modify_auth_idempotent",
         # The auth bit OR is idempotent in apply (630-633), but
         # that does not make the whole transaction an idempotent
         # tesSUCCESS: preclaim can still reject tfSetfAuth
         # (tefNO_AUTH_REQUIRED, 204-210) and touching an
         # otherwise-default already-authorized line deletes it
         # (672-677).
         [settrust_modify(new_limit=100, set_auth=True,
                          flags_in=L["lsfLowAuth"] | L["lsfLowReserve"])[0:2],
          settrust_modify(new_limit=100, high=True, set_auth=True)[0:2],
          settrust_preclaim(set_auth=True, require_auth=False,
                            line_exists=True,
                            line_flags=L["lsfLowAuth"]),
          settrust_modify(new_limit=0, set_auth=True,
                          flags_in=L["lsfLowAuth"]
                          | L["lsfLowReserve"])[0]],
         [("tesSUCCESS", L["lsfLowAuth"] | L["lsfLowReserve"]),
          ("tesSUCCESS", L["lsfHighAuth"] | L["lsfHighReserve"]),
          "tefNO_AUTH_REQUIRED", "tesSUCCESS:trustDelete"])
    case("settrust_modify_freeze_transitions",
         [settrust_modify(new_limit=100, set_f=True)[0:4],
          settrust_modify(new_limit=0, set_f=True)[0:4],
          settrust_modify(new_limit=0, clear_f=True,
                          flags_in=L["lsfLowFreeze"]
                          | L["lsfLowReserve"])[0:4],
          settrust_modify(new_limit=100, set_f=True, no_freeze=True)[0:2]],
         [("tesSUCCESS", L["lsfLowFreeze"] | L["lsfLowReserve"], 1, 0),
          ("tesSUCCESS", L["lsfLowFreeze"] | L["lsfLowReserve"], 1, 0),
          ("tesSUCCESS:trustDelete", 0, -1, 0),
          ("tesSUCCESS", L["lsfLowReserve"])])
    case("settrust_delete_default_conditions",
         [settrust_modify(new_limit=0)[0],  # both sides default
          settrust_modify(new_limit=0, set_auth=True)[0],  # auth alone
          settrust_modify(new_limit=0, balance_low=5)[0],
          settrust_modify(new_limit=0, quality_in=5)[0],
          settrust_modify(new_limit=0, set_noripple=True)[0],
          settrust_modify(new_limit=0, low_default_ripple=False)[0],
          settrust_modify(new_limit=0, high_limit=5)[0]],
         ["tesSUCCESS:trustDelete", "tesSUCCESS:trustDelete",
          "tesSUCCESS", "tesSUCCESS", "tesSUCCESS",
          "tesSUCCESS", "tesSUCCESS"])
    case("settrust_modify_insufficient_reserve",
         [settrust_modify(new_limit=100, owner_count=2,
                          prior_balance=15)[0],
          settrust_modify(new_limit=100, owner_count=2,
                          prior_balance=16)[0],
          settrust_modify(new_limit=0, owner_count=2,
                          prior_balance=0)[0]],  # delete branch first
         ["tecINSUF_RESERVE_LINE", "tesSUCCESS",
          "tesSUCCESS:trustDelete"])
    case("is_frozen_helper",
         [is_frozen(currency_is_xrp=True, global_freeze=True),
          is_frozen(global_freeze=True, issuer_eq_account=True),
          is_frozen(line_flags=L["lsfHighFreeze"], issuer_high=True),
          is_frozen(line_flags=L["lsfLowFreeze"], issuer_high=True),
          is_frozen(line_flags=L["lsfLowFreeze"], issuer_high=False),
          is_frozen(line_flags=None),
          is_frozen(line_flags=L["lsfLowDeepFreeze"], issuer_high=False)],
         [False, True, True, False, True, False, False])
    case("is_deep_frozen_helper",
         [is_deep_frozen(line_flags=L["lsfLowDeepFreeze"]),
          is_deep_frozen(line_flags=L["lsfHighDeepFreeze"]),
          is_deep_frozen(line_flags=L["lsfLowFreeze"]),
          is_deep_frozen(line_flags=None),
          is_deep_frozen(issuer_eq_account=True,
                         line_flags=L["lsfLowDeepFreeze"]),
          is_deep_frozen(currency_is_xrp=True,
                         line_flags=L["lsfLowDeepFreeze"])],
         [True, True, False, False, False, False])
    case("is_global_frozen_helper",
         [is_global_frozen(issuer_is_xrp=True, global_freeze=True),
          is_global_frozen(issuer_exists=False, global_freeze=True),
          is_global_frozen(global_freeze=True),
          is_global_frozen()],
         [False, False, True, False])
    case("account_holds_freeze_handling",
         [account_holds(balance_low=50),
          account_holds(balance_low=50, account_high=True),
          account_holds(balance_low=50, frozen=True),
          account_holds(balance_low=50, deep_frozen=True),
          account_holds(balance_low=50, frozen=True,
                        zero_if_frozen=False),
          account_holds(balance_low=50, line_exists=False)],
         [50, -50, 0, 0, 50, 0])
    case("check_freeze_payment_step",
         [check_freeze_step(dst_global_freeze=True),
          check_freeze_step(line_flags=L["lsfHighFreeze"], dst_high=True),
          check_freeze_step(line_flags=L["lsfLowFreeze"], dst_high=True),
          check_freeze_step(line_flags=L["lsfLowDeepFreeze"],
                            dst_high=True),
          check_freeze_step(line_flags=0)],
         ["terNO_LINE", "terNO_LINE", "tesSUCCESS", "terNO_LINE",
          "tesSUCCESS"])
    case("require_auth_helper",
         [require_auth(is_xrp=True, require_auth_flag=True),
          require_auth(issuer_eq_account=True, require_auth_flag=True),
          require_auth(line_flags=None, strong=True),
          require_auth(line_flags=None),
          require_auth(line_flags=None, require_auth_flag=True),
          require_auth(line_flags=L["lsfLowAuth"], require_auth_flag=True,
                       account_high=True),
          require_auth(line_flags=L["lsfHighAuth"],
                       require_auth_flag=True, account_high=True),
          require_auth(line_flags=L["lsfHighAuth"],
                       require_auth_flag=True, account_high=False),
          require_auth(line_flags=0, require_auth_flag=False)],
         ["tesSUCCESS", "tesSUCCESS", "tecNO_LINE", "tesSUCCESS",
          "tecNO_LINE", "tesSUCCESS", "tecNO_AUTH", "tesSUCCESS",
          "tesSUCCESS"])
    case("accountset_requireauth",
         [accountset_preflight(set_flag=2, clear_flag=2),
          accountset_preflight(set_require_auth=True,
                               clear_require_auth=True),
          accountset_preclaim(set_flag=2, owner_dir_empty=False),
          accountset_preclaim(set_flag=2, owner_dir_empty=False,
                              retry=True),
          accountset_preclaim(flags_in=H["lsfRequireAuth"], set_flag=2,
                              owner_dir_empty=False),
          accountset_preclaim(set_flag=2),
          accountset_apply(set_flag=2),
          accountset_apply(flags_in=H["lsfRequireAuth"], clear_flag=2)],
         ["temINVALID_FLAG", "temINVALID_FLAG", "tecOWNERS", "terOWNERS",
          "tesSUCCESS", "tesSUCCESS",
          ("tesSUCCESS", H["lsfRequireAuth"]), ("tesSUCCESS", 0)])
    case("accountset_nofreeze_globalfreeze",
         [accountset_apply(set_flag=6),
          accountset_apply(set_flag=6, sig_master=False),
          accountset_apply(flags_in=0x00100000, set_flag=6,
                           sig_master=False),
          accountset_apply(flags_in=H["lsfNoFreeze"], clear_flag=6),
          accountset_apply(set_flag=7),
          accountset_apply(flags_in=H["lsfGlobalFreeze"], clear_flag=7),
          accountset_apply(flags_in=H["lsfGlobalFreeze"]
                           | H["lsfNoFreeze"], clear_flag=7)],
         [("tesSUCCESS", H["lsfNoFreeze"]),
          ("tecNEED_MASTER_KEY", 0),
          ("tesSUCCESS", 0x00100000 | H["lsfNoFreeze"]),
          ("tesSUCCESS", H["lsfNoFreeze"]),
          ("tesSUCCESS", H["lsfGlobalFreeze"]),
          ("tesSUCCESS", 0),
          ("tesSUCCESS", H["lsfGlobalFreeze"] | H["lsfNoFreeze"])])
    case("accountset_clawback_flag_set",
         [accountset_preclaim(flags_in=H["lsfNoFreeze"], set_flag=16,
                              owner_dir_empty=False),
          accountset_preclaim(set_flag=16, owner_dir_empty=False),
          accountset_preclaim(set_flag=16),
          accountset_apply(set_flag=16),
          accountset_preclaim(flags_in=H["lsfNoFreeze"], set_flag=16,
                              clawback_enabled=False),
          accountset_apply(set_flag=16, clawback_enabled=False)],
         ["tecNO_PERMISSION", "tecOWNERS", "tesSUCCESS",
          ("tesSUCCESS", H["lsfAllowTrustLineClawback"]),
          "tesSUCCESS", ("tesSUCCESS", 0)])
    case("accountset_clawback_clear_and_conflict",
         [accountset_apply(flags_in=H["lsfAllowTrustLineClawback"],
                           clear_flag=16),  # no clear branch: stays set
          accountset_preclaim(flags_in=H["lsfAllowTrustLineClawback"],
                              set_flag=6),
          accountset_preclaim(flags_in=H["lsfAllowTrustLineClawback"],
                              set_flag=6, clawback_enabled=False),
          accountset_apply(flags_in=H["lsfAllowTrustLineClawback"],
                           set_flag=6, clawback_enabled=False)],
         [("tesSUCCESS", H["lsfAllowTrustLineClawback"]),
          "tecNO_PERMISSION", "tesSUCCESS",
          ("tesSUCCESS", H["lsfAllowTrustLineClawback"]
           | H["lsfNoFreeze"])])
    case("accountset_clawback_clear_nonempty_owner_dir",
         # Combined preclaim+apply for ClearFlag 16 with a nonempty
         # owner directory and existing trust lines: preclaim has
         # no clear branch (SetAccount.cpp:247-309) and apply only
         # sets the flag (661-667), so the clear is a tesSUCCESS
         # no-op and the flag stays set. Setting and clearing the
         # same flag in one transaction is still temINVALID_FLAG
         # in preflight (79-83).
         [accountset_clear_clawback_combined(
              flags_in=H["lsfAllowTrustLineClawback"],
              owner_dir_empty=False, trust_lines_exist=True),
          accountset_clear_clawback_combined(
              flags_in=H["lsfAllowTrustLineClawback"],
              owner_dir_empty=False, trust_lines_exist=True,
              clawback_enabled=False),
          accountset_clear_clawback_combined(
              flags_in=H["lsfAllowTrustLineClawback"],
              owner_dir_empty=True, trust_lines_exist=False),
          accountset_clear_clawback_combined(
              flags_in=0, owner_dir_empty=False,
              trust_lines_exist=True),
          accountset_preflight(set_flag=16, clear_flag=16)],
         [("tesSUCCESS", "tesSUCCESS",
           H["lsfAllowTrustLineClawback"], True),
          ("tesSUCCESS", "tesSUCCESS",
           H["lsfAllowTrustLineClawback"], True),
          ("tesSUCCESS", "tesSUCCESS",
           H["lsfAllowTrustLineClawback"], False),
          ("tesSUCCESS", "tesSUCCESS", 0, True),
          "temINVALID_FLAG"])
    case("clawback_preflight_iou",
         [clawback_preflight_iou(holder_field=True, amount=0),
          clawback_preflight_iou(issuer_eq_holder=True),
          clawback_preflight_iou(is_xrp=True),
          clawback_preflight_iou(amount=0),
          clawback_preflight_iou(amount=-5),
          clawback_preflight_iou(amount=10)],
         ["temMALFORMED", "temBAD_AMOUNT", "temBAD_AMOUNT",
          "temBAD_AMOUNT", "temBAD_AMOUNT", "tesSUCCESS"])
    case("clawback_preclaim_order",
         [clawback_preclaim(holder_exists=False),
          clawback_preclaim(single_asset_vault=True, holder_pseudo=True,
                            holder_amm=True),
          clawback_preclaim(holder_amm=True, allow_clawback=False),
          clawback_preclaim(allow_clawback=False, line_exists=False),
          clawback_preclaim(no_freeze=True),
          clawback_preclaim(line_exists=False),  # incl. non-issuer
          clawback_preclaim(balance_low=50, issuer_high=False),
          clawback_preclaim(balance_low=-50, issuer_high=True),
          clawback_preclaim(balance_low=0, holds=0),
          clawback_preclaim(balance_low=-50, issuer_high=False,
                            holds=50),
          clawback_preclaim()],
         ["terNO_ACCOUNT", "tecPSEUDO_ACCOUNT", "tecAMM_ACCOUNT",
          "tecNO_PERMISSION", "tecNO_PERMISSION", "tecNO_LINE",
          "tecNO_PERMISSION", "tecNO_PERMISSION",
          "tecINSUFFICIENT_FUNDS", "tesSUCCESS", "tesSUCCESS"])
    case("clawback_apply_min",
         [clawback_apply(amount=80, spendable=50),  # over balance: capped
          clawback_apply(amount=30, spendable=50),
          clawback_apply(amount=50, spendable=50)],
         [50, 30, 50])
    case("clawback_frozen_deep_frozen_end_to_end",
         # Spendable is derived inside clawback_end_to_end from
         # line_flags/global state under fhIGNORE_FREEZE
         # (Clawback.cpp:146-153,241-256); the fourth element is
         # the fhZERO_IF_FROZEN reading of the same state.
         # Holder is the low account, issuer high, balance 50,
         # unless stated; amount 80 caps at the balance.
         [clawback_end_to_end(),
          clawback_end_to_end(line_flags=L["lsfHighFreeze"]),
          clawback_end_to_end(line_flags=L["lsfLowFreeze"]),
          clawback_end_to_end(line_flags=L["lsfLowDeepFreeze"]),
          clawback_end_to_end(line_flags=L["lsfHighDeepFreeze"]),
          clawback_end_to_end(line_flags=L["lsfHighFreeze"]
                              | L["lsfLowDeepFreeze"]),
          clawback_end_to_end(global_freeze=True),
          clawback_end_to_end(amount=30,
                              line_flags=L["lsfHighFreeze"]
                              | L["lsfHighDeepFreeze"]),
          clawback_end_to_end(balance_low=-50, issuer_high=False,
                              line_flags=L["lsfLowFreeze"]
                              | L["lsfHighDeepFreeze"]),
          clawback_end_to_end(line_flags=L["lsfHighFreeze"],
                              allow_clawback=False)],
         [("tesSUCCESS", 50, 50, 50),
          ("tesSUCCESS", 50, 50, 0),
          ("tesSUCCESS", 50, 50, 50),
          ("tesSUCCESS", 50, 50, 0),
          ("tesSUCCESS", 50, 50, 0),
          ("tesSUCCESS", 50, 50, 0),
          ("tesSUCCESS", 50, 50, 0),
          ("tesSUCCESS", 30, 50, 0),
          ("tesSUCCESS", 50, 50, 0),
          ("tecNO_PERMISSION", 0, 50, 0)])
    case("tx_amendment_gates",
         [tx_amendment_gate("Clawback", {}),
          tx_amendment_gate("Clawback", {"featureClawback": True}),
          tx_amendment_gate("AMMClawback", {"featureClawback": True}),
          tx_amendment_gate("AMMClawback", {"featureAMMClawback": True}),
          tx_amendment_gate("TrustSet", {})],
         ["temDISABLED", "tesSUCCESS", "temDISABLED", "tesSUCCESS",
          "tesSUCCESS"])
    case("ammclawback_preflight",
         [ammclawback_preflight(issuer_eq_holder=True),
          ammclawback_preflight(asset_is_xrp=True),
          ammclawback_preflight(two_assets=True,
                                second_issuer_same=False),
          ammclawback_preflight(asset_issuer_is_caller=False),
          ammclawback_preflight(amount_issue_match=False),
          ammclawback_preflight(amount=0),
          ammclawback_preflight(amount=None),
          ammclawback_preflight()],
         ["temMALFORMED", "temMALFORMED", "temINVALID_FLAG",
          "temMALFORMED", "temBAD_AMOUNT", "temBAD_AMOUNT",
          "tesSUCCESS", "tesSUCCESS"])
    case("ammclawback_preclaim",
         [ammclawback_preclaim(holder_exists=False, amm_exists=False),
          ammclawback_preclaim(amm_exists=False, allow_clawback=False),
          ammclawback_preclaim(allow_clawback=False),
          ammclawback_preclaim(no_freeze=True),
          ammclawback_preclaim()],
         ["terNO_ACCOUNT", "terNO_AMM", "tecNO_PERMISSION",
          "tecNO_PERMISSION", "tesSUCCESS"])
    case("freeze_consumers_model",
         # Each expected code is derived from the cited consumer
         # branch (see the consumer functions above and REPORT.md
         # section 6); inputs are line flags, account order, and
         # global-freeze state, and the model functions compute
         # the outcome. PayChan is deliberately absent: its
         # freeze/auth absence is a documented-only search result,
         # not a harness assertion.
         [is_individual_frozen(line_flags=L["lsfHighFreeze"],
                               issuer_high=True),
          is_individual_frozen(line_flags=L["lsfLowFreeze"],
                               issuer_high=True),
          is_individual_frozen(line_flags=L["lsfLowFreeze"],
                               issuer_high=False),
          is_individual_frozen(line_flags=L["lsfHighFreeze"],
                               issuer_eq_account=True),
          is_individual_frozen(currency_is_xrp=True,
                               line_flags=L["lsfHighFreeze"]),
          # Payment path step, StepChecks.h:32-85.
          check_freeze_step(dst_global_freeze=True),
          check_freeze_step(line_flags=L["lsfHighFreeze"],
                            dst_high=True),
          check_freeze_step(line_flags=L["lsfLowFreeze"],
                            dst_high=True),
          check_freeze_step(line_flags=L["lsfLowDeepFreeze"],
                            dst_high=True),
          # Offer create, CreateOffer.cpp:171-184. Creator is the
          # low account, taker-gets issuer high, balance 50.
          offer_create_preclaim(pays_global=True),
          offer_create_preclaim(gets_global=True),
          offer_create_preclaim(gets_line_flags=L["lsfHighFreeze"]),
          offer_create_preclaim(gets_line_flags=L["lsfLowDeepFreeze"]),
          offer_create_preclaim(gets_line_flags=L["lsfLowFreeze"]),
          offer_create_preclaim(),
          # Offer accept, CreateOffer.cpp:233-318. Account high,
          # issuer low, so the auth flag is lsfLowAuth.
          offer_accept_asset(issuer_exists=False),
          offer_accept_asset(issuer_exists=False, retry=True),
          offer_accept_asset(require_auth_flag=True, line_flags=None),
          offer_accept_asset(require_auth_flag=True,
                             line_flags=L["lsfHighAuth"]),
          offer_accept_asset(require_auth_flag=True,
                             line_flags=L["lsfLowAuth"]
                             | L["lsfLowFreeze"]),
          offer_accept_asset(require_auth_flag=True,
                             line_flags=L["lsfLowAuth"]
                             | L["lsfHighDeepFreeze"]),
          offer_accept_asset(line_flags=L["lsfLowFreeze"]),
          offer_accept_asset(line_flags=None),
          offer_accept_asset(issuer_eq_account=True,
                             require_auth_flag=True, line_flags=None),
          offer_accept_asset(issuer_eq_account=True,
                             deposit_preauth=True,
                             require_auth_flag=True, line_flags=None),
          # Offer stream, OfferStream.cpp:280-330.
          offer_stream_action(line_flags=L["lsfLowDeepFreeze"]),
          offer_stream_action(line_flags=L["lsfHighFreeze"]),
          offer_stream_action(line_flags=L["lsfLowFreeze"]),
          offer_stream_action(global_freeze=True),
          offer_stream_action(line_flags=0),
          # Check create, CreateCheck.cpp:102-146. Creator low,
          # issuer high, destination above issuer.
          check_create_preclaim(global_frozen=True),
          check_create_preclaim(src_line_flags=L["lsfHighFreeze"]),
          check_create_preclaim(src_line_flags=L["lsfLowFreeze"]),
          check_create_preclaim(dst_line_flags=L["lsfHighFreeze"]),
          check_create_preclaim(dst_line_flags=L["lsfLowFreeze"]),
          check_create_preclaim(src_line_flags=L["lsfLowDeepFreeze"],
                                dst_line_flags=L["lsfHighDeepFreeze"]),
          check_create_preclaim(),
          # Check cash, CashCheck.cpp:150-237. Owner low,
          # destination high, issuer between them; auth flag is
          # lsfLowAuth, issuer-side freeze is lsfLowFreeze.
          check_cash_preclaim(owner_line_flags=L["lsfHighFreeze"]),
          check_cash_preclaim(owner_line_flags=L["lsfLowDeepFreeze"]),
          check_cash_preclaim(value=60),
          check_cash_preclaim(dst_line_flags=None),
          check_cash_preclaim(dst_line_flags=None,
                              makes_trust_line=True,
                              require_auth_flag=True),
          check_cash_preclaim(require_auth_flag=True,
                              dst_line_flags=L["lsfHighAuth"]),
          check_cash_preclaim(require_auth_flag=True,
                              dst_line_flags=L["lsfLowAuth"]
                              | L["lsfLowFreeze"]),
          check_cash_preclaim(require_auth_flag=True,
                              dst_line_flags=L["lsfLowAuth"]
                              | L["lsfHighFreeze"]),
          check_cash_preclaim(dst_line_flags=L["lsfHighDeepFreeze"]),
          check_cash_preclaim(global_freeze=True),
          check_cash_preclaim(),
          # Escrow create, Escrow.cpp:240-279. Account low,
          # destination high; issuer-side freeze flags are
          # lsfHighFreeze (account line) and lsfLowFreeze
          # (destination line).
          escrow_create_iou(require_auth_flag=True,
                            account_line_flags=L["lsfHighFreeze"]),
          escrow_create_iou(require_auth_flag=True,
                            account_line_flags=L["lsfHighAuth"],
                            dest_line_flags=0),
          escrow_create_iou(account_line_flags=L["lsfHighFreeze"]),
          escrow_create_iou(dest_line_flags=L["lsfLowFreeze"]),
          escrow_create_iou(account_line_flags=L["lsfLowFreeze"]),
          escrow_create_iou(account_line_flags=L["lsfLowDeepFreeze"]),
          escrow_create_iou(amount=60),
          escrow_create_iou(),
          # Escrow finish, Escrow.cpp:715-737.
          escrow_finish_iou(dest_line_flags=L["lsfLowFreeze"]),
          escrow_finish_iou(dest_line_flags=L["lsfHighDeepFreeze"]),
          escrow_finish_iou(require_auth_flag=True,
                            dest_line_flags=L["lsfHighDeepFreeze"]),
          escrow_finish_iou(issuer_eq_dest=True,
                            require_auth_flag=True,
                            dest_line_flags=None),
          escrow_finish_iou(),
          # AMM create, AMMCreate.cpp:96-118. Assets are
          # (line_flags, account_high, require_auth, global);
          # account high for both, auth flag lsfLowAuth,
          # issuer-side freeze lsfLowFreeze.
          amm_create_preclaim([(L["lsfLowFreeze"], True, False, False),
                               (None, True, True, False)]),
          amm_create_preclaim([(L["lsfLowAuth"], True, True, False),
                               (L["lsfLowFreeze"], True, False, False)]),
          amm_create_preclaim([(0, True, False, True),
                               (0, True, False, False)]),
          amm_create_preclaim([(L["lsfHighFreeze"], True, False, False),
                               (0, True, False, False)]),
          # AMM deposit pool gate, AMMDeposit.cpp:246-275.
          amm_deposit_pool_gate(False, [(L["lsfLowFreeze"], True,
                                         False, False)]),
          amm_deposit_pool_gate(True, [(L["lsfLowFreeze"], True,
                                        False, False)]),
          amm_deposit_pool_gate(True, [(0, True, True, False)]),
          amm_deposit_pool_gate(True, [(L["lsfLowAuth"], True,
                                        True, False)]),
          # AMM deposit amount, AMMDeposit.cpp:281-326. AMM
          # account low (issuer-side freeze lsfHighFreeze),
          # depositor high (individual freeze lsfLowFreeze).
          amm_deposit_amount(amm_line_flags=L["lsfHighFreeze"]),
          amm_deposit_amount(account_line_flags=L["lsfLowFreeze"]),
          amm_deposit_amount(account_line_flags=L["lsfHighFreeze"]),
          amm_deposit_amount(global_freeze=True),
          amm_deposit_amount(require_auth_flag=True,
                             account_line_flags=0),
          amm_deposit_amount(),
          # AMM withdraw amount, AMMWithdraw.cpp:208-245.
          amm_withdraw_amount(amount=60,
                              amm_line_flags=L["lsfHighFreeze"]),
          amm_withdraw_amount(amm_line_flags=L["lsfHighFreeze"]),
          amm_withdraw_amount(account_line_flags=L["lsfLowFreeze"]),
          amm_withdraw_amount()],
         [True, False, True, False, False,
          "terNO_LINE", "terNO_LINE", "tesSUCCESS", "terNO_LINE",
          "tecFROZEN", "tecFROZEN", "tecUNFUNDED_OFFER",
          "tecUNFUNDED_OFFER", "tesSUCCESS", "tesSUCCESS",
          "tecNO_ISSUER", "terNO_ACCOUNT", "tecNO_LINE",
          "tecNO_AUTH", "tesSUCCESS", "tecFROZEN", "tesSUCCESS",
          "tesSUCCESS", "tecNO_LINE", "tesSUCCESS",
          "remove_offer", "unfunded_owner_funds_zero", "keep_offer",
          "unfunded_owner_funds_zero", "keep_offer",
          "tecFROZEN", "tecFROZEN", "tesSUCCESS", "tecFROZEN",
          "tesSUCCESS", "tesSUCCESS", "tesSUCCESS",
          "tecPATH_PARTIAL", "tecPATH_PARTIAL", "tecPATH_PARTIAL",
          "tecNO_LINE", "tecNO_AUTH", "tecNO_AUTH", "tecFROZEN",
          "tesSUCCESS", "tesSUCCESS", "tecPATH_PARTIAL",
          "tesSUCCESS",
          "tecNO_AUTH", "tecNO_AUTH", "tecFROZEN", "tecFROZEN",
          "tesSUCCESS", "tesSUCCESS", "tecINSUFFICIENT_FUNDS",
          "tesSUCCESS",
          "tesSUCCESS", "tecFROZEN", "tecNO_AUTH", "tesSUCCESS",
          "tesSUCCESS",
          "tecNO_LINE", "tecFROZEN", "tecFROZEN", "tesSUCCESS",
          "tesSUCCESS", "tecFROZEN", "tecNO_AUTH", "tesSUCCESS",
          "tecFROZEN", "tecFROZEN", "tesSUCCESS", "tecFROZEN",
          "tecNO_AUTH", "tesSUCCESS",
          "tecAMM_BALANCE", "tecFROZEN", "tecFROZEN", "tesSUCCESS"])
    case("invariant_transfers_not_frozen",
         [invariant_frozen_transfer(),
          invariant_frozen_transfer(global_freeze=True),
          invariant_frozen_transfer(deep=True),
          invariant_frozen_transfer(freeze=True, sender_side=True),
          invariant_frozen_transfer(freeze=True, sender_side=False),
          invariant_frozen_transfer(global_freeze=True,
                                    issuer_only_flow=True),
          invariant_frozen_transfer(deep=True, amm_line=True,
                                    override_privilege=True),
          invariant_frozen_transfer(global_freeze=True, amm_line=True,
                                    override_privilege=True),
          invariant_frozen_transfer(global_freeze=True,
                                    override_privilege=True),
          invariant_frozen_transfer(global_freeze=True, enforce=False)],
         [True, False, False, False, True, True, False, True, True,
          True])
    case("delegate_settrust_permission",
         [delegate_settrust("TrustlineAuthorize", TF["tfSetfAuth"]),
          delegate_settrust("TrustlineFreeze", TF["tfSetfAuth"]),
          delegate_settrust("TrustlineFreeze", TF["tfSetFreeze"]),
          delegate_settrust("TrustlineUnfreeze", TF["tfClearFreeze"]),
          delegate_settrust("TrustlineFreeze", TF["tfSetNoRipple"]),
          delegate_settrust("TrustlineFreeze", TF["tfSetFreeze"],
                            quality_present=True),
          delegate_settrust("TrustlineFreeze", TF["tfSetFreeze"],
                            line_exists=False),
          delegate_settrust("TrustlineFreeze", TF["tfSetFreeze"],
                            limit_changed=True)],
         ["tesSUCCESS", "tecNO_DELEGATE_PERMISSION", "tesSUCCESS",
          "tesSUCCESS", "tecNO_DELEGATE_PERMISSION",
          "tecNO_DELEGATE_PERMISSION", "tecNO_DELEGATE_PERMISSION",
          "tecNO_DELEGATE_PERMISSION"])
    case("exact_result_codes",
         [CODES[k] for k in sorted(CODES, key=lambda k: CODES[k])],
         [-299, -298, -297, -293, -279, -278, -276, -273, -191, -96,
          -94, -93, -87, 0, 122, 124, 126, 127, 132, 134, 135, 137,
          139, 142, 159, 166, 168, 196, 198])

    canonical = json.dumps(
        {"pin": PIN, "tf": TF, "asf": ASF, "lsf_acct": H,
         "lsf_line": L, "codes": CODES, "quality_one": QUALITY_ONE},
        sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode()).hexdigest()
    case("constants_canonical_sha256_full", digest,
         EXPECTED_CONSTANTS_SHA256)
    out = {"cases": cases, "constants_canonical_sha256": digest,
           "overall_pass": all(c["pass"] for c in cases),
           "pinned_commit": PIN}
    print(json.dumps(out, indent=2, sort_keys=True))
    if out["overall_pass"]:
        print(f"HARNESS PASS: all {len(cases)} cases passed",
              file=sys.stderr)
        return 0
    print("HARNESS FAIL", file=sys.stderr)
    return 1

if __name__ == "__main__":
    sys.exit(main())
