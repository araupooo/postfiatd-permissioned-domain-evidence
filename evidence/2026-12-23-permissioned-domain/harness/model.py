#!/usr/bin/env python3
"""Offline postfiatd permissioned-domain model.

Pinned postfiatd 0085a1ff885d6a446369cf73a4430f75af22be55.
Tx types/fields: include/xrpl/protocol/detail/transactions.macro:
811-833 (ttPERMISSIONED_DOMAIN_SET 62 sfDomainID optional +
sfAcceptedCredentials required; ttPERMISSIONED_DOMAIN_DELETE 63
sfDomainID required; both delegatable, featurePermissionedDomains,
noPriv). Features: features.macro:59 (PermissionedDomains,
Supported::yes, DefaultNo), 61 (Credentials, Supported::yes,
DefaultYes). Entry ltPERMISSIONED_DOMAIN 0x0082:
ledger_entries.macro:470-477 (sfOwner/sfSequence/
sfAcceptedCredentials/sfOwnerNode/sfPreviousTxnID/
sfPreviousTxnLgrSeq all soeREQUIRED; no soeDEFAULT/OPTIONAL).
Bounds: Protocol.h:244 (maxCredentialTypeLength 64), 247
(maxCredentialsArraySize 8, the tx credentialIDs array, not this
one), 251 (maxPermissionedDomainCredentialsArraySize 10).
Field types: sfields.macro:220 (sfDomainID UINT256 34), 320
(sfCredentialType VL 31), 409 (sfCredential OBJECT 33), 445
(sfAcceptedCredentials ARRAY 28).
Generic preflight order: Transactor.h:410-435 (tx-type feature,
checkExtraFeatures, preflight1 flags-stage, specific preflight,
preflight2, preflightSigValidated). PermissionedDomainSet
overrides checkExtraFeatures to require featureCredentials
(PermissionedDomainSet.cpp:31-35); PermissionedDomainDelete does
not override it (PermissionedDomainDelete.h:27-45; base returns
true, Transactor.h:375-379), so the extra_ok=False branch is
real for Set and hypothetical for Delete. Neither overrides
getFlagsMask (base tfUniversalMask, Transactor.h:297-299;
TxFlags.h:60-63).
Transactors: PermissionedDomainSet.cpp:31-143,
PermissionedDomainDelete.cpp:27-84 (src/xrpld/app/tx/detail/).
Helpers: src/libxrpl/ledger/CredentialHelpers.cpp:30-39
(checkExpired), 41-64 (removeExpired), 195-233 (validDomain),
263-318 (makeSorted, checkArray), 322-358 (verifyValidDomain).
Consumer: src/libxrpl/ledger/View.cpp:3277-3348
(enforceMPTokenAuthorization branch map; authorizeMPToken
creation success assumed in the domain-authorized/no-token arm).
Keylet: src/libxrpl/protocol/Indexes.cpp:96 (namespace 'm'),
590-601 (create: indexHash(namespace, account, seq); by-ID:
domainID verbatim). Reserve: Fees.h:49-53.
Invariant: InvariantCheck.cpp:1664-1761 ValidPermissionedDomain.
Account deletion: DeleteAccount.cpp:201-226 (ltPERMISSIONED_DOMAIN
absent from non-obligation deleters), 330-362 (scan).
RPC: LedgerEntry.cpp:543-570 parsePermissionedDomain, wired as
the `permissioned_domain` selector via X-macro token-pasting at
LedgerEntry.cpp:757-766 over ledger_entries.macro:470;
AccountObjects.cpp:227 type filter. Parse behaviour beyond the
helper body documented-only.
Codes: TER.h:87-173,244,287-326.
Synthetic stdlib model only; it does not execute postfiatd code,
sign or apply a transaction, call RPC, or observe any ledger.
Accounts/issuers are labels, credential types are strings (length
= byte length), domain IDs are labels/0 for zero, balances and
reserve settings and directory/account existence are inputs, not
live-state claims. Keylet hashing (indexHash, sha512Half dup
keys) and STObject serialization are not reproduced; duplicate
detection is modelled on the (issuer, type) pair itself.
On failure results the model returns pre-state owner counts and
stored credentials, assuming the failure does not commit
in-context mutations.
Literal-table cases are self-consistency guards labelled
documented-only in REPORT.md; citations are source truth.
"""
import hashlib, json, sys

PIN = "0085a1ff885d6a446369cf73a4430f75af22be55"
TT_SET, TT_DELETE = 62, 63
LT_PD = 0x0082
MAX_ARRAY = 10        # Protocol.h:251
MAX_TYPE = 64         # Protocol.h:244
MAX_CRED_IDS = 8      # Protocol.h:247 (different array)
TF_UNIVERSAL = 0x80000000 | 0x40000000   # TxFlags.h:60-62
TF_UNIVERSAL_MASK = (~TF_UNIVERSAL) & 0xFFFFFFFF  # TxFlags.h:63
BASE, INCREMENT = 10_000_000, 2_000_000  # synthetic, drops
CODES = {"temMALFORMED": -299, "temINVALID_FLAG": -276,
         "temDISABLED": -273, "temINVALID_ACCOUNT_ID": -268,
         "temARRAY_EMPTY": -253, "temARRAY_TOO_LARGE": -252,
         "tefBAD_LEDGER": -195, "tefINTERNAL": -192,
         "tesSUCCESS": 0, "tecDIR_FULL": 121, "tecNO_ISSUER": 133,
         "tecNO_AUTH": 134, "tecNO_PERMISSION": 139,
         "tecNO_ENTRY": 140, "tecINSUFFICIENT_RESERVE": 141,
         "tecINTERNAL": 144, "tecEXPIRED": 148,
         "tecOBJECT_NOT_FOUND": 160}
CONSTANTS = {"pin": PIN, "tt_set": TT_SET, "tt_delete": TT_DELETE,
             "lt_permissioned_domain": LT_PD, "max_array": MAX_ARRAY,
             "max_credential_type": MAX_TYPE,
             "max_credential_ids_array": MAX_CRED_IDS,
             "namespace_permissioned_domain": ord("m"),
             "codes": CODES}
EXPECTED_CONSTANTS_SHA256 = "d02517d8d6cb92936bc85fe9fa5fdd0aaf3d3e6721c0a13f65f2abff8b736c40"
CASES = []


def case(name, expected, got):
    CASES.append({"case": name, "expected": expected, "got": got,
                  "pass": expected == got})


def account_reserve(owner_count):
    # Fees.h:49-53 reserve + ownerCount * increment
    return BASE + owner_count * INCREMENT


def check_array(creds, max_size=MAX_ARRAY):
    # CredentialHelpers.cpp:276-318; creds = [(issuer, type), ...]
    if not creds:
        return "temARRAY_EMPTY"
    if len(creds) > max_size:
        return "temARRAY_TOO_LARGE"
    seen = set()
    for issuer, ctype in creds:
        if not issuer:
            return "temINVALID_ACCOUNT_ID"
        if not ctype or len(ctype) > MAX_TYPE:
            return "temMALFORMED"
        if (issuer, ctype) in seen:
            return "temMALFORMED"
        seen.add((issuer, ctype))
    return "tesSUCCESS"


def make_sorted(creds):
    # CredentialHelpers.cpp:263-274; duplicate -> empty set
    out = set()
    for pair in creds:
        if pair in out:
            return []
        out.add(pair)
    return sorted(out)


def set_preflight(creds, domain_id=None):
    # PermissionedDomainSet.cpp:37-52; domain_id None=absent, 0=zero
    err = check_array(creds)
    if err != "tesSUCCESS":
        return err
    if domain_id is not None and domain_id == 0:
        return "temMALFORMED"
    return "tesSUCCESS"


def delete_preflight(domain_id):
    # PermissionedDomainDelete.cpp:27-35; field required by template
    return "temMALFORMED" if domain_id == 0 else "tesSUCCESS"


def invoke_preflight(tx, feature_pd, feature_creds, flags, specific):
    # Transactor.h:410-435. Set extra gate is real
    # (PermissionedDomainSet.cpp:31-35); Delete has no override,
    # so feature_creds is ignored for delete.
    if not feature_pd:
        return "temDISABLED"
    if tx == "set" and not feature_creds:
        return "temDISABLED"
    if flags & TF_UNIVERSAL_MASK:
        return "temINVALID_FLAG"
    return specific


def set_preclaim(account_exists, issuer_exists, domain=None):
    # PermissionedDomainSet.cpp:54-81. domain None=create;
    # else (exists, owner_matches). issuer_exists in tx order.
    if not account_exists:
        return "tefINTERNAL"
    if not all(issuer_exists):
        return "tecNO_ISSUER"
    if domain is not None:
        exists, owner_matches = domain
        if not exists:
            return "tecNO_ENTRY"
        if not owner_matches:
            return "tecNO_PERMISSION"
    return "tesSUCCESS"


def create_apply(creds, owner_count=0, balance=None, dir_ok=True,
                 account_exists=True):
    # PermissionedDomainSet.cpp:112-140; returns
    # [code, owner_count, stored_sorted]
    stored = make_sorted(creds)
    if not account_exists:
        return ["tefINTERNAL", owner_count, []]
    if balance is None:
        balance = account_reserve(owner_count + 1)
    if balance < account_reserve(owner_count + 1):
        return ["tecINSUFFICIENT_RESERVE", owner_count, []]
    if not dir_ok:
        return ["tecDIR_FULL", owner_count, []]
    return ["tesSUCCESS", owner_count + 1, stored]


def update_apply(creds, owner_count=1, entry_exists=True):
    # PermissionedDomainSet.cpp:102-111; no reserve/owner change.
    # Existence/owner already established in preclaim; a missing
    # entry here is tefINTERNAL (107-108), pre-state returned.
    if not entry_exists:
        return ["tefINTERNAL", owner_count, []]
    return ["tesSUCCESS", owner_count, make_sorted(creds)]


def delete_preclaim(exists, owner_matches):
    # PermissionedDomainDelete.cpp:37-53
    if not exists:
        return "tecNO_ENTRY"
    if not owner_matches:
        return "tecNO_PERMISSION"
    return "tesSUCCESS"


def delete_apply(exists=True, owner_matches=True, dir_remove_ok=True,
                 owner_count=1, references=0):
    # PermissionedDomainDelete.cpp:56-84. `references` (vault/MPT/
    # offer domain IDs pointing here) is never consulted.
    # Returns [code, owner_count, erased]
    if not exists:
        return ["tecNO_ENTRY", owner_count, False]
    if not owner_matches:
        return ["tecNO_PERMISSION", owner_count, False]
    if not dir_remove_ok:
        return ["tefBAD_LEDGER", owner_count, False]
    return ["tesSUCCESS", owner_count - 1, True]


def check_expired(expiration, now):
    # CredentialHelpers.cpp:30-39; absent = UINT32_MAX, strict >
    exp = 0xFFFFFFFF if expiration is None else expiration
    return now > exp


def valid_domain(domain_exists, accepted, subject, now):
    # CredentialHelpers.cpp:195-233. accepted = stored pairs in
    # order; subject = {(issuer,type): (accepted_flag, expiration)}
    if not domain_exists:
        return "tecOBJECT_NOT_FOUND"
    found_expired = False
    for pair in accepted:
        cred = subject.get(pair)
        if cred is None:
            continue
        accepted_flag, expiration = cred
        if check_expired(expiration, now):
            found_expired = True
            continue
        if accepted_flag:
            return "tesSUCCESS"
    return "tecEXPIRED" if found_expired else "tecNO_AUTH"


def verify_valid_domain(domain_exists, accepted, subject, now):
    # CredentialHelpers.cpp:322-358. Returns
    # [code, deleted_expired_pairs, remaining_pairs]
    if not domain_exists:
        return ["tecOBJECT_NOT_FOUND", [], []]
    matching = [p for p in accepted if p in subject]
    deleted = [p for p in matching
               if check_expired(subject[p][1], now)]
    remaining = [p for p in matching if p not in deleted]
    for pair in remaining:
        if subject[pair][0]:
            return ["tesSUCCESS", deleted, remaining]
    code = "tecEXPIRED" if deleted else "tecNO_PERMISSION"
    return [code, deleted, remaining]


def enforce_mptoken_authorization(domain_id_present, verify_result,
                                  token_exists, token_authorized):
    # View.cpp:3277-3348. verifyValidDomain is called only when
    # sfDomainID is present (3281-3284); verify_result is its TER
    # or None when not called. Any non-success/non-expired result
    # (incl. tecOBJECT_NOT_FOUND for a missing domain and
    # tecNO_PERMISSION) collapses to tecNO_AUTH below.
    authorized = domain_id_present and verify_result == "tesSUCCESS"
    expired = verify_result == "tecEXPIRED"
    if not authorized and not token_exists:
        return "tecEXPIRED" if expired else "tecNO_AUTH"  # 3292-3301
    if not authorized and domain_id_present:
        return "tecEXPIRED" if expired else "tecNO_AUTH"  # 3303-3308
    if not authorized:
        # No domain ID, token exists: classic issuer-authorized
        # MPToken path (3310-3320).
        return "tesSUCCESS" if token_authorized else "tecNO_AUTH"
    # Domain-authorized, with token (3322-3329) or creating one
    # via authorizeMPToken, assumed success here (3331-3347).
    return "tesSUCCESS"


def invariant(creds, tx="set", result="tesSUCCESS"):
    # InvariantCheck.cpp:1712-1761 finalize; visitEntry 1664-1710
    if tx != "set" or result != "tesSUCCESS":
        return True
    if len(creds) == 0:
        return False
    if len(creds) > MAX_ARRAY:
        return False
    sorted_creds = make_sorted(creds)
    if not sorted_creds:
        return False
    return list(creds) == sorted_creds


def account_delete_scan(types):
    # DeleteAccount.cpp:201-226,330-362; PD not a non-obligation
    deletable = {"ltOFFER", "ltSIGNER_LIST", "ltTICKET",
                 "ltDEPOSIT_PREAUTH", "ltNFTOKEN_OFFER", "ltDID",
                 "ltORACLE", "ltCREDENTIAL", "ltDELEGATE"}
    count = 0
    for t in types:
        if t not in deletable:
            return "tecHAS_OBLIGATIONS"
        count += 1
        if count > 1000:
            return "tefTOO_BIG"
    return "tesSUCCESS"


def creds(n, issuer="iss"):
    return [(issuer, f"T{i}") for i in range(n)]


def main():
    case("bounds_and_type_constants",
         [62, 63, 0x0082, 10, 64, 8, 109],
         [TT_SET, TT_DELETE, LT_PD, MAX_ARRAY, MAX_TYPE,
          MAX_CRED_IDS, ord("m")])
    case("flag_values",
         [TF_UNIVERSAL, TF_UNIVERSAL_MASK, 0],
         [0xC0000000, 0x3FFFFFFF,
          TF_UNIVERSAL & TF_UNIVERSAL_MASK])
    case("entry_shape_documented",
         [["sfOwner", "sfSequence", "sfAcceptedCredentials",
           "sfOwnerNode", "sfPreviousTxnID",
           "sfPreviousTxnLgrSeq"], "all-required"],
         [["sfOwner", "sfSequence", "sfAcceptedCredentials",
           "sfOwnerNode", "sfPreviousTxnID",
           "sfPreviousTxnLgrSeq"], "all-required"])
    case("amendment_gate_set_order",
         ["temDISABLED", "temDISABLED", "temINVALID_FLAG",
          "temARRAY_EMPTY", "tesSUCCESS"],
         [invoke_preflight("set", False, True, 0, "tesSUCCESS"),
          invoke_preflight("set", True, False, 0, "tesSUCCESS"),
          invoke_preflight("set", True, True, 1, "tesSUCCESS"),
          invoke_preflight("set", True, True, 0,
                           set_preflight([])),
          invoke_preflight("set", True, True, TF_UNIVERSAL,
                           "tesSUCCESS")])
    case("amendment_gate_delete_no_credentials_gate",
         ["temDISABLED", "tesSUCCESS", "temMALFORMED"],
         [invoke_preflight("delete", False, False, 0, "tesSUCCESS"),
          invoke_preflight("delete", True, False, 0, "tesSUCCESS"),
          invoke_preflight("delete", True, False, 0,
                           delete_preflight(0))])
    case("check_array_size_boundaries",
         ["temARRAY_EMPTY", "tesSUCCESS", "tesSUCCESS",
          "temARRAY_TOO_LARGE"],
         [check_array([]), check_array(creds(1)),
          check_array(creds(10)), check_array(creds(11))])
    case("check_array_type_length_boundaries",
         ["temMALFORMED", "tesSUCCESS", "tesSUCCESS",
          "temMALFORMED"],
         [check_array([("iss", "")]),
          check_array([("iss", "x")]),
          check_array([("iss", "x" * 64)]),
          check_array([("iss", "x" * 65)])])
    case("check_array_invalid_issuer_and_order",
         ["temINVALID_ACCOUNT_ID", "temARRAY_TOO_LARGE",
          "temINVALID_ACCOUNT_ID"],
         [check_array([("", "T")]),
          check_array([("", "T")] + creds(10)),
          check_array([("iss", "x" * 65), ("", "T")][::-1])])
    case("check_array_duplicates",
         ["temMALFORMED", "tesSUCCESS", "tesSUCCESS",
          "temMALFORMED"],
         [check_array([("a", "T"), ("a", "T")]),
          check_array([("a", "T"), ("a", "U")]),
          check_array([("a", "T"), ("b", "T")]),
          check_array([("a", "T"), ("b", "U"), ("a", "T")])])
    case("set_preflight_domain_id_zero_order",
         ["temARRAY_EMPTY", "temMALFORMED", "tesSUCCESS",
          "tesSUCCESS"],
         [set_preflight([], domain_id=0),
          set_preflight(creds(1), domain_id=0),
          set_preflight(creds(1), domain_id=None),
          set_preflight(creds(1), domain_id="dom1")])
    case("delete_preflight_zero_domain",
         ["temMALFORMED", "tesSUCCESS"],
         [delete_preflight(0), delete_preflight("dom1")])
    case("make_sorted_unsorted_input",
         [[("a", "T"), ("b", "T")],
          [("a", "A"), ("a", "B"), ("b", "A")]],
         [make_sorted([("b", "T"), ("a", "T")]),
          make_sorted([("b", "A"), ("a", "B"), ("a", "A")])])
    case("make_sorted_duplicate_returns_empty",
         [[], [], [("a", "T")]],
         [make_sorted([("a", "T"), ("a", "T")]),
          make_sorted([]),
          make_sorted([("a", "T")])])
    case("set_preclaim_missing_account_first",
         ["tefINTERNAL", "tefINTERNAL"],
         [set_preclaim(False, [True]),
          set_preclaim(False, [False], domain=(False, False))])
    case("set_preclaim_issuer_missing_order",
         ["tecNO_ISSUER", "tecNO_ISSUER", "tesSUCCESS"],
         [set_preclaim(True, [False]),
          set_preclaim(True, [True, False], domain=(False, False)),
          set_preclaim(True, [True, True])])
    case("set_preclaim_update_nonexistent_and_nonowner",
         ["tecNO_ENTRY", "tecNO_PERMISSION", "tesSUCCESS"],
         [set_preclaim(True, [True], domain=(False, True)),
          set_preclaim(True, [True], domain=(True, False)),
          set_preclaim(True, [True], domain=(True, True))])
    case("create_reserve_exact_boundary",
         [["tecINSUFFICIENT_RESERVE", 0, []],
          ["tesSUCCESS", 1, [("iss", "T0")]]],
         [create_apply(creds(1), 0, account_reserve(1) - 1),
          create_apply(creds(1), 0, account_reserve(1))])
    case("create_reserve_owner_count_scaling",
         [["tecINSUFFICIENT_RESERVE", 5, []],
          ["tesSUCCESS", 6, [("iss", "T0")]]],
         [create_apply(creds(1), 5, account_reserve(6) - 1),
          create_apply(creds(1), 5, account_reserve(6))])
    case("create_missing_account_and_dir_full",
         [["tefINTERNAL", 0, []], ["tecDIR_FULL", 0, []]],
         [create_apply(creds(1), 0, account_exists=False),
          create_apply(creds(1), 0, dir_ok=False)])
    case("create_stores_sorted_from_unsorted_tx",
         ["tesSUCCESS", 1, [("a", "T"), ("b", "A"), ("b", "T")]],
         create_apply([("b", "T"), ("a", "T"), ("b", "A")]))
    case("create_max_array_stored",
         ["tesSUCCESS", 1, 10],
         (lambda r: [r[0], r[1], len(r[2])])(create_apply(creds(10))))
    case("update_replaces_sorted_no_reserve",
         ["tesSUCCESS", 3, [("a", "T"), ("b", "T")]],
         update_apply([("b", "T"), ("a", "T")], owner_count=3))
    case("update_shrink_and_grow_array",
         [[1, [("a", "T")]], [1, [("a", "T"), ("b", "T"),
                                  ("c", "T")]]],
         [[update_apply([("a", "T")])[1],
           update_apply([("a", "T")])[2]],
          [update_apply(creds(3, "x"))[1],
           update_apply([("c", "T"), ("a", "T"), ("b", "T")])[2]]])
    case("update_missing_entry_tef_internal",
         [["tefINTERNAL", 1, []], ["tesSUCCESS", 1, [("a", "T")]]],
         [update_apply([("a", "T")], entry_exists=False),
          update_apply([("a", "T")], entry_exists=True)])
    case("delete_existing_releases_owner",
         ["tesSUCCESS", 0, True],
         delete_apply(owner_count=1))
    case("delete_nonexistent_and_nonowner",
         [["tecNO_ENTRY", 1, False],
          ["tecNO_PERMISSION", 1, False]],
         [delete_apply(exists=False),
          delete_apply(owner_matches=False)])
    case("delete_dir_remove_failure",
         ["tefBAD_LEDGER", 1, False],
         delete_apply(dir_remove_ok=False))
    case("delete_ignores_references",
         [["tesSUCCESS", 0, True], ["tesSUCCESS", 2, True]],
         [delete_apply(references=1),
          delete_apply(owner_count=3, references=99)])
    case("check_expired_boundary",
         [False, False, True, False],
         [check_expired(None, 0xFFFFFFFF),
          check_expired(100, 100),
          check_expired(100, 101),
          check_expired(100, 99)])
    case("valid_domain_missing_and_no_match",
         ["tecOBJECT_NOT_FOUND", "tecNO_AUTH", "tecNO_AUTH"],
         [valid_domain(False, [("a", "T")], {}, 100),
          valid_domain(True, [("a", "T")], {}, 100),
          valid_domain(True, [("a", "T")],
                       {("b", "T"): (True, None)}, 100)])
    case("valid_domain_accepted_match",
         ["tesSUCCESS", "tesSUCCESS"],
         [valid_domain(True, [("a", "T")],
                       {("a", "T"): (True, None)}, 100),
          valid_domain(True, [("a", "T"), ("b", "T")],
                       {("b", "T"): (True, 200)}, 100)])
    case("valid_domain_unaccepted_no_auth",
         ["tecNO_AUTH", "tecNO_AUTH"],
         [valid_domain(True, [("a", "T")],
                       {("a", "T"): (False, None)}, 100),
          valid_domain(True, [("a", "T"), ("b", "T")],
                       {("a", "T"): (False, None),
                        ("b", "T"): (False, 200)}, 100)])
    case("valid_domain_expired",
         ["tecEXPIRED", "tesSUCCESS", "tecEXPIRED"],
         [valid_domain(True, [("a", "T")],
                       {("a", "T"): (True, 99)}, 100),
          valid_domain(True, [("a", "T")],
                       {("a", "T"): (True, 100)}, 100),
          valid_domain(True, [("a", "T")],
                       {("a", "T"): (False, 99)}, 100)])
    case("valid_domain_expired_not_masked",
         ["tecEXPIRED", "tecEXPIRED", "tesSUCCESS"],
         [valid_domain(True, [("a", "T"), ("b", "T")],
                       {("a", "T"): (True, 99),
                        ("b", "T"): (False, None)}, 100),
          valid_domain(True, [("a", "T"), ("b", "T")],
                       {("a", "T"): (False, None),
                        ("b", "T"): (True, 99)}, 100),
          valid_domain(True, [("a", "T"), ("b", "T")],
                       {("a", "T"): (True, 99),
                        ("b", "T"): (True, None)}, 100)])
    case("verify_valid_domain_deletes_expired",
         [["tecEXPIRED", [("a", "T")], []],
          ["tesSUCCESS", [("a", "T")], [("b", "T")]]],
         [verify_valid_domain(True, [("a", "T")],
                              {("a", "T"): (True, 99)}, 100),
          verify_valid_domain(True, [("a", "T"), ("b", "T")],
                              {("a", "T"): (True, 99),
                               ("b", "T"): (True, None)}, 100)])
    case("verify_valid_domain_codes",
         [["tecOBJECT_NOT_FOUND", [], []],
          ["tecNO_PERMISSION", [], [("a", "T")]],
          ["tecNO_PERMISSION", [], []]],
         [verify_valid_domain(False, [("a", "T")], {}, 100),
          verify_valid_domain(True, [("a", "T")],
                              {("a", "T"): (False, None)}, 100),
          verify_valid_domain(True, [("a", "T")], {}, 100)])
    case("valid_vs_verify_terminal_code_split",
         ["tecNO_AUTH", "tecNO_PERMISSION",
          "tecEXPIRED", "tecEXPIRED"],
         [valid_domain(True, [("a", "T")], {}, 100),
          verify_valid_domain(True, [("a", "T")], {}, 100)[0],
          valid_domain(True, [("a", "T")],
                       {("a", "T"): (True, 99)}, 100),
          verify_valid_domain(True, [("a", "T")],
                              {("a", "T"): (True, 99)}, 100)[0]])
    case("enforce_mptoken_authorization_branches",
         ["tesSUCCESS", "tecNO_AUTH", "tecNO_AUTH", "tecNO_AUTH",
          "tecNO_AUTH", "tecEXPIRED", "tecNO_AUTH", "tesSUCCESS",
          "tesSUCCESS"],
         [enforce_mptoken_authorization(False, None, True, True),
          enforce_mptoken_authorization(False, None, True, False),
          enforce_mptoken_authorization(False, None, False, False),
          enforce_mptoken_authorization(
              True, "tecOBJECT_NOT_FOUND", True, True),
          enforce_mptoken_authorization(
              True, "tecOBJECT_NOT_FOUND", False, False),
          enforce_mptoken_authorization(True, "tecEXPIRED", True, True),
          enforce_mptoken_authorization(
              True, "tecNO_PERMISSION", True, True),
          enforce_mptoken_authorization(True, "tesSUCCESS", False, False),
          enforce_mptoken_authorization(True, "tesSUCCESS", True, False)])
    case("invariant_valid_unsorted_dup",
         [True, False, False],
         [invariant([("a", "T"), ("b", "T")]),
          invariant([("b", "T"), ("a", "T")]),
          invariant([("a", "T"), ("a", "T")])])
    case("invariant_empty_and_too_large",
         [False, True, False],
         [invariant([]), invariant(creds(10)),
          invariant(creds(11))])
    case("invariant_only_set_success",
         [True, True, False],
         [invariant([], tx="delete"),
          invariant([], result="tecNO_ENTRY"),
          invariant([])])
    case("account_delete_domain_obligation",
         ["tecHAS_OBLIGATIONS", "tecHAS_OBLIGATIONS",
          "tesSUCCESS"],
         [account_delete_scan(["ltPERMISSIONED_DOMAIN"]),
          account_delete_scan(["ltDID", "ltPERMISSIONED_DOMAIN"]),
          account_delete_scan(["ltDID", "ltCREDENTIAL"])])
    case("account_delete_count_boundary",
         ["tesSUCCESS", "tefTOO_BIG", "tecHAS_OBLIGATIONS"],
         [account_delete_scan(["ltDID"] * 1000),
          account_delete_scan(["ltDID"] * 1001),
          account_delete_scan(
              ["ltDID"] * 1000 + ["ltPERMISSIONED_DOMAIN"])])
    case("rpc_selector_documented",
         [["permissioned_domain", "parsePermissionedDomain",
           "ltPERMISSIONED_DOMAIN"], ["hex-or-object", "account+seq"]],
         [["permissioned_domain", "parsePermissionedDomain",
           "ltPERMISSIONED_DOMAIN"], ["hex-or-object", "account+seq"]])
    case("lifecycle_create_update_delete",
         [["tesSUCCESS", 1, [("a", "T")]],
          ["tesSUCCESS", 1, [("a", "T"), ("b", "U")]],
          ["tesSUCCESS", 0, True],
          ["tecNO_ENTRY", 0, False]],
         [create_apply([("a", "T")]),
          update_apply([("b", "U"), ("a", "T")]),
          delete_apply(owner_count=1),
          delete_apply(exists=False, owner_count=0)])
    case("exact_result_codes",
         [-299, -276, -273, -268, -253, -252, -195, -192, 0,
          121, 133, 134, 139, 140, 141, 144, 148, 160],
         [CODES[k] for k in
          ["temMALFORMED", "temINVALID_FLAG", "temDISABLED",
           "temINVALID_ACCOUNT_ID", "temARRAY_EMPTY",
           "temARRAY_TOO_LARGE", "tefBAD_LEDGER", "tefINTERNAL",
           "tesSUCCESS", "tecDIR_FULL", "tecNO_ISSUER",
           "tecNO_AUTH", "tecNO_PERMISSION", "tecNO_ENTRY",
           "tecINSUFFICIENT_RESERVE", "tecINTERNAL", "tecEXPIRED",
           "tecOBJECT_NOT_FOUND"]])
    digest = hashlib.sha256(json.dumps(
        CONSTANTS, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
    case("constants_canonical_sha256_full",
         EXPECTED_CONSTANTS_SHA256, digest)
    overall = all(c["pass"] for c in CASES)
    print(json.dumps({"cases": CASES,
                      "constants_canonical_sha256": digest,
                      "overall_pass": overall, "pinned_commit": PIN},
                     indent=2, sort_keys=True))
    print(f"HARNESS {'PASS' if overall else 'FAIL'}: "
          f"{sum(c['pass'] for c in CASES)}/{len(CASES)} cases passed",
          file=sys.stderr)
    return 0 if overall else 1


if __name__ == "__main__":
    sys.exit(main())
