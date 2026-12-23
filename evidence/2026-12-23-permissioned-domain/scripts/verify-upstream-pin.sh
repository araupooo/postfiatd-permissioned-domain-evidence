#!/usr/bin/env bash
# Fetch postfiatd at the pinned commit, verify HEAD, and grep anchor
# symbols as spot checks. The greps below are anchors only: they do
# not verify every line cited in REPORT.md.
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
echo "+ grep -n maxPermissionedDomainCredentialsArraySize include/xrpl/protocol/Protocol.h"
grep -n "maxPermissionedDomainCredentialsArraySize" include/xrpl/protocol/Protocol.h
echo "+ grep -n ttPERMISSIONED_DOMAIN_SET include/xrpl/protocol/detail/transactions.macro"
grep -n "ttPERMISSIONED_DOMAIN_SET" include/xrpl/protocol/detail/transactions.macro
echo "+ grep -n ltPERMISSIONED_DOMAIN include/xrpl/protocol/detail/ledger_entries.macro"
grep -n "ltPERMISSIONED_DOMAIN" include/xrpl/protocol/detail/ledger_entries.macro
echo "+ grep -n PermissionedDomainSet::checkExtraFeatures src/xrpld/app/tx/detail/PermissionedDomainSet.cpp"
grep -n "PermissionedDomainSet::checkExtraFeatures" src/xrpld/app/tx/detail/PermissionedDomainSet.cpp
echo "+ grep -n PermissionedDomainSet::preflight src/xrpld/app/tx/detail/PermissionedDomainSet.cpp"
grep -n "PermissionedDomainSet::preflight" src/xrpld/app/tx/detail/PermissionedDomainSet.cpp
echo "+ grep -n PermissionedDomainDelete::doApply src/xrpld/app/tx/detail/PermissionedDomainDelete.cpp"
grep -n "PermissionedDomainDelete::doApply" src/xrpld/app/tx/detail/PermissionedDomainDelete.cpp
echo "+ grep -n checkArray src/libxrpl/ledger/CredentialHelpers.cpp"
grep -n "checkArray" src/libxrpl/ledger/CredentialHelpers.cpp
echo "+ grep -n validDomain src/libxrpl/ledger/CredentialHelpers.cpp"
grep -n "validDomain" src/libxrpl/ledger/CredentialHelpers.cpp
echo "+ grep -n ValidPermissionedDomain src/xrpld/app/tx/detail/InvariantCheck.cpp"
grep -n "ValidPermissionedDomain" src/xrpld/app/tx/detail/InvariantCheck.cpp
echo "+ grep -n tecOBJECT_NOT_FOUND include/xrpl/protocol/TER.h"
grep -n "tecOBJECT_NOT_FOUND" include/xrpl/protocol/TER.h
echo "UPSTREAM PIN CHECK PASS"
