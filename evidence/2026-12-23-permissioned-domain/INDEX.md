# Index — 2026-12-23 permissioned domain

Pinned postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`.
Every claim in REPORT.md maps to a pinned citation or a harness case.
Literal-table cases are self-consistency guards labelled
documented-only; citations are source truth for those values
(`harness/model.py`, output in `logs/harness.json` / `logs/harness.log`).
PermissionedDomainSet.cpp/.h, PermissionedDomainDelete.cpp/.h,
Transactor.h, InvariantCheck.cpp/.h, DeleteAccount.cpp,
VaultDeposit.cpp = `src/xrpld/app/tx/detail/<name>`;
CredentialHelpers.cpp = `src/libxrpl/ledger/CredentialHelpers.cpp`;
View.cpp = `src/libxrpl/ledger/View.cpp`; Indexes.cpp =
`src/libxrpl/protocol/Indexes.cpp`; LedgerEntry.cpp,
AccountObjects.cpp = `src/xrpld/rpc/handlers/<name>`;
Protocol.h, TER.h, TxFlags.h, Fees.h = `include/xrpl/protocol/<name>`;
transactions.macro, ledger_entries.macro, features.macro,
sfields.macro = `include/xrpl/protocol/detail/<name>`.

| Claim | Source / case | Label |
|---|---|---|
| Two tx types 62/63, delegatable, featurePermissionedDomains, fields (S1) | transactions.macro:811-834; bounds_and_type_constants | documented-only |
| PermissionedDomains DefaultNo, Credentials DefaultYes (S1) | features.macro:59,61 | documented-only |
| Entry ltPERMISSIONED_DOMAIN 0x0082 all-required, no soeDEFAULT (S1) | ledger_entries.macro:470-477; entry_shape_documented | documented-only |
| Bounds array 10, type 64, credentialIDs 8 distinct (S1) | Protocol.h:244,247,251; bounds_and_type_constants | documented-only |
| Field type codes 34/31/33/28 (S1) | sfields.macro:220,320,409,445 | documented-only |
| Generic gate order, temDISABLED first (S1) | Transactor.h:410-435; amendment_gate_set_order | verified |
| Set extra gate featureCredentials, Delete none (S1) | PermissionedDomainSet.cpp:31-35; PermissionedDomainDelete.h:27-45; Transactor.h:375-379; amendment_gate_set_order, amendment_gate_delete_no_credentials_gate | verified |
| Flag mask tfUniversalMask, temINVALID_FLAG (S1) | TxFlags.h:60-63; Transactor.h:297-299,425; flag_values, amendment_gate_set_order | verified |
| checkArray size first: empty temARRAY_EMPTY, 10 pass, 11 temARRAY_TOO_LARGE (S2) | CredentialHelpers.cpp:279-285; check_array_size_boundaries | verified |
| Type length 0/65 temMALFORMED, 1/64 pass (S2) | CredentialHelpers.cpp:299-306; check_array_type_length_boundaries | verified |
| Zero issuer temINVALID_ACCOUNT_ID, size before element (S2) | CredentialHelpers.cpp:279-297; check_array_invalid_issuer_and_order | verified |
| Duplicate pair temMALFORMED, same-issuer/type variants pass (S2) | CredentialHelpers.cpp:308-314; check_array_duplicates | verified |
| Set preflight array before zero-domain temMALFORMED (S2) | PermissionedDomainSet.cpp:40-49; set_preflight_domain_id_zero_order | verified |
| Delete preflight zero-only temMALFORMED (S2) | PermissionedDomainDelete.cpp:27-35; delete_preflight_zero_domain | verified |
| makeSorted sorts issuer-then-type, unsorted input normalized (S2) | CredentialHelpers.cpp:263-274; PermissionedDomainSet.cpp:91-100; make_sorted_unsorted_input | verified |
| makeSorted duplicate returns empty set (S2) | CredentialHelpers.cpp:269-271; make_sorted_duplicate_returns_empty | verified |
| Preclaim missing account tefINTERNAL first (S3) | PermissionedDomainSet.cpp:59-60; set_preclaim_missing_account_first | verified |
| Preclaim issuer existence tecNO_ISSUER before domain checks (S3) | PermissionedDomainSet.cpp:62-78; set_preclaim_issuer_missing_order | verified |
| Update nonexistent tecNO_ENTRY, non-owner tecNO_PERMISSION (S3) | PermissionedDomainSet.cpp:70-78; set_preclaim_update_nonexistent_and_nonowner | verified |
| Create reserve accountReserve(owner+1), equality passes (S3) | PermissionedDomainSet.cpp:116-120; Fees.h:49-53; create_reserve_exact_boundary, create_reserve_owner_count_scaling | verified |
| Create dir full tecDIR_FULL, missing account tefINTERNAL (S3) | PermissionedDomainSet.cpp:87-89,131-134; create_missing_account_and_dir_full | verified |
| Create stores sorted, owner +1, max array 10 (S3) | PermissionedDomainSet.cpp:91-100,128-140; create_stores_sorted_from_unsorted_tx, create_max_array_stored | verified |
| Domain ID keylet namespace 'm', account+seq; by-ID verbatim; ticket sfSequence-0 identity unmodelled (S3, limits) | Indexes.cpp:96,590-601; PermissionedDomainSet.cpp:122-129 | documented-only |
| Update replaces sorted, no reserve/owner change, shrink/grow; missing entry tefINTERNAL (S3) | PermissionedDomainSet.cpp:102-111; update_replaces_sorted_no_reserve, update_shrink_and_grow_array, update_missing_entry_tef_internal | verified |
| Delete owner-only tecNO_ENTRY/tecNO_PERMISSION (S4) | PermissionedDomainDelete.cpp:37-53; delete_nonexistent_and_nonowner | verified |
| Delete releases owner -1, erases (S4) | PermissionedDomainDelete.cpp:76-83; delete_existing_releases_owner | verified |
| Delete dirRemove failure tefBAD_LEDGER pre-state (S4) | PermissionedDomainDelete.cpp:67-74; delete_dir_remove_failure | verified |
| Delete ignores references/obligations (S4) | PermissionedDomainDelete.cpp:56-84; CredentialHelpers.cpp:198; delete_ignores_references | verified |
| Expiration strict >, absent never expires (S5) | CredentialHelpers.cpp:30-39; check_expired_boundary | verified |
| validDomain missing tecOBJECT_NOT_FOUND, no match tecNO_AUTH (S5) | CredentialHelpers.cpp:199-201,232; valid_domain_missing_and_no_match | verified |
| validDomain accepted unexpired match tesSUCCESS (S5) | CredentialHelpers.cpp:218-228; valid_domain_accepted_match | verified |
| validDomain unaccepted tecNO_AUTH (S5) | CredentialHelpers.cpp:225-232; valid_domain_unaccepted_no_auth | verified |
| validDomain expired tecEXPIRED, equality not expired (S5) | CredentialHelpers.cpp:220-232; valid_domain_expired | verified |
| Expired not masked by unaccepted, either order (S5) | CredentialHelpers.cpp:218-232; valid_domain_expired_not_masked | verified |
| verifyValidDomain deletes expired, tecEXPIRED/tesSUCCESS (S5) | CredentialHelpers.cpp:333-358; verify_valid_domain_deletes_expired | verified |
| verifyValidDomain missing/unaccepted codes (S5) | CredentialHelpers.cpp:329-331,353-357; verify_valid_domain_codes | verified |
| Terminal split tecNO_AUTH vs tecNO_PERMISSION (S5) | CredentialHelpers.cpp:232,357; valid_vs_verify_terminal_code_split | verified |
| Consumers requireAuth/vault suppress-or-map (S5) | View.cpp:3222-3239; VaultDeposit.cpp:112-131 | documented-only |
| enforceMPTokenAuthorization: domain-only verify call, missing-domain collapse to tecNO_AUTH, classic authorized token passes (S5) | View.cpp:3277-3348; enforce_mptoken_authorization_branches | verified |
| Domain is account-delete obligation tecHAS_OBLIGATIONS (S6) | DeleteAccount.cpp:201-226,330-362; account_delete_domain_obligation | verified |
| Deletable count 1000 pass, 1001 tefTOO_BIG, obligation scan order (S6) | DeleteAccount.cpp:330-362; account_delete_count_boundary | verified |
| RPC permissioned_domain selector X-macro, parse shapes (S6) | LedgerEntry.cpp:543-570,757-766; ledger_entries.macro:470; AccountObjects.cpp:227; rpc_selector_documented | documented-only |
| Invariant non-empty/<=10/unique/sorted (S7) | InvariantCheck.cpp:1723-1757; invariant_valid_unsorted_dup, invariant_empty_and_too_large | verified |
| Invariant only Set+tesSUCCESS (S7) | InvariantCheck.cpp:1720-1721; invariant_only_set_success | verified |
| Invariant visitEntry after-state quirk (S7) | InvariantCheck.cpp:1699-1709 | documented-only |
| Lifecycle create/update/delete/re-delete (S3-S4) | PermissionedDomainSet.cpp:85-143; PermissionedDomainDelete.cpp:57-84; lifecycle_create_update_delete | verified |
| Exact TER values (S8) | TER.h:87-326; exact_result_codes | documented-only |
| Constants digest | harness/model.py CONSTANTS; constants_canonical_sha256_full | verified |
