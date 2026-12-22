#!/usr/bin/env bash
# Fetch postfiatd at the pinned commit and verify HEAD + cited lines.
set -euo pipefail
PIN=0085a1ff885d6a446369cf73a4430f75af22be55
WORK="$(mktemp -d)"
echo "+ git init $WORK && cd $WORK"
git init -q "$WORK" && cd "$WORK"
echo "+ git remote add origin https://github.com/postfiatorg/postfiatd.git"
git remote add origin https://github.com/postfiatorg/postfiatd.git
echo "+ git fetch --depth 1 origin $PIN"
git fetch -q --depth 1 origin "$PIN"
echo "+ git checkout FETCH_HEAD"
git checkout -q FETCH_HEAD
echo "+ git rev-parse HEAD"
HEAD_SHA="$(git rev-parse HEAD)"
echo "$HEAD_SHA"
test "$HEAD_SHA" = "$PIN"
echo "PIN VERIFIED: HEAD == $PIN"
echo "+ grep -n tfSetDeepFreeze include/xrpl/protocol/TxFlags.h"
grep -n "tfSetDeepFreeze" include/xrpl/protocol/TxFlags.h
echo "+ grep -n lsfLowDeepFreeze include/xrpl/protocol/LedgerFormats.h"
grep -n "lsfLowDeepFreeze" include/xrpl/protocol/LedgerFormats.h
echo "+ grep -n computeFreezeFlags src/xrpld/app/tx/detail/SetTrust.cpp"
grep -n "computeFreezeFlags" src/xrpld/app/tx/detail/SetTrust.cpp
echo "+ grep -n SetTrust::preclaim src/xrpld/app/tx/detail/SetTrust.cpp"
grep -n "SetTrust::preclaim" src/xrpld/app/tx/detail/SetTrust.cpp
echo "+ grep -n asfAllowTrustLineClawback src/xrpld/app/tx/detail/SetAccount.cpp"
grep -n "asfAllowTrustLineClawback" src/xrpld/app/tx/detail/SetAccount.cpp
echo "+ grep -n Clawback::preclaim src/xrpld/app/tx/detail/Clawback.cpp"
grep -n "Clawback::preclaim" src/xrpld/app/tx/detail/Clawback.cpp
echo "+ grep -n AMMClawback::preflight src/xrpld/app/tx/detail/AMMClawback.cpp"
grep -n "AMMClawback::preflight" src/xrpld/app/tx/detail/AMMClawback.cpp
echo "+ grep -n isDeepFrozen src/libxrpl/ledger/View.cpp"
grep -n "isDeepFrozen" src/libxrpl/ledger/View.cpp
echo "+ grep -n checkFreeze src/xrpld/app/paths/detail/StepChecks.h"
grep -n "checkFreeze" src/xrpld/app/paths/detail/StepChecks.h
echo "+ grep -n tecFROZEN include/xrpl/protocol/TER.h"
grep -n "tecFROZEN" include/xrpl/protocol/TER.h
echo "UPSTREAM PIN CHECK PASS"
