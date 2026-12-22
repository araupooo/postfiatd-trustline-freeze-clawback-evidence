# Postfiatd trust-line freeze, authorization, and clawback evidence pack

SetTrust limit/quality/flag validation and state transitions,
reserve and owner-count rules, line creation and deletion, freeze
and deep-freeze helpers and invariants, global freeze, RequireAuth
and per-line authorization, which operations consult freeze and
authorization, IOU and MPT clawback, AMMClawback gating, and exact
negative result codes at a pinned commit.
Evidence: `evidence/2026-12-22-trustline-freeze-clawback/` (REPORT.md,
INDEX.md, harness/model.py, scripts/verify-upstream-pin.sh,
unedited logs, MANIFEST.sha256, local-copy transcript; the genuine
clean-clone check runs in CI, not in that transcript). CI:
harness, upstream pin, manifest, tamper detection, clean clone;
separate tamper-abort expected-failure workflow.
