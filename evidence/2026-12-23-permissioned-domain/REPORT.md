# Postfiatd permissioned domain evidence

Pinned upstream: postfiatorg/postfiatd
`0085a1ff885d6a446369cf73a4430f75af22be55`. All citations are
file:line in that checkout. Path shorthand:
PermissionedDomainSet.cpp/.h, PermissionedDomainDelete.cpp/.h,
Transactor.h, InvariantCheck.cpp, DeleteAccount.cpp,
VaultDeposit.cpp = `src/xrpld/app/tx/detail/<name>`;
CredentialHelpers.cpp = `src/libxrpl/ledger/CredentialHelpers.cpp`;
View.cpp = `src/libxrpl/ledger/View.cpp`; Indexes.cpp =
`src/libxrpl/protocol/Indexes.cpp`; LedgerEntry.cpp,
AccountObjects.cpp = `src/xrpld/rpc/handlers/<name>`;
Protocol.h, TER.h, TxFlags.h, Fees.h =
`include/xrpl/protocol/<name>`; transactions.macro,
ledger_entries.macro, features.macro, sfields.macro =
`include/xrpl/protocol/detail/<name>`.

Method: source trace plus an executable offline model
(`harness/model.py`, 47 cases, unedited output in `logs/`:
`logs/harness.json` is the full JSON output; `logs/harness.log`
is the single unedited PASS summary line the harness writes to
stderr, so it is thin by construction).
[FAKTA] = directly in cited source; [ESTIMASI] = modelled or
reported number, not measured on a live network; [ANALISIS] =
interpretation. Literal-table cases are self-consistency guards
labelled documented-only in INDEX.md; citations are source truth
for those values. Synthetic reserve settings in the harness
(base 10,000,000, increment 2,000,000 drops) are inputs, not
live fee claims [ESTIMASI]. Accounts, issuers and domain IDs are
labels; credential types are strings whose length is the byte
length.

## S1. Types, entry, generic gate

[FAKTA] Two transaction types: ttPERMISSIONED_DOMAIN_SET 62
(sfDomainID soeOPTIONAL, sfAcceptedCredentials soeREQUIRED) and
ttPERMISSIONED_DOMAIN_DELETE 63 (sfDomainID soeREQUIRED); both
Delegation::delegatable, both gated on
featurePermissionedDomains, both noPriv
(transactions.macro:811-834). Presence of sfDomainID in a Set
is the create/update switch: absent creates, present updates
(PermissionedDomainSet.cpp:70,102) [FAKTA].
[FAKTA] featurePermissionedDomains is Supported::yes with
VoteBehavior::DefaultNo (features.macro:59) and
featureCredentials Supported::yes DefaultYes (features.macro:61);
a voting default is not proof of activation on any network
[ANALISIS].
[FAKTA] The entry is ltPERMISSIONED_DOMAIN 0x0082 with sfOwner,
sfSequence, sfAcceptedCredentials, sfOwnerNode,
sfPreviousTxnID and sfPreviousTxnLgrSeq all soeREQUIRED
(ledger_entries.macro:470-477). There is no soeDEFAULT or
soeOPTIONAL field and no domain-specific flag in the template
[FAKTA]. The stored sfSequence is the creating transaction's
sequence (PermissionedDomainSet.cpp:129), which is also a
keylet input (S3) [FAKTA].
[FAKTA] Bounds: at most 10 accepted-credential pairs
(maxPermissionedDomainCredentialsArraySize, Protocol.h:251),
each credential type 1-64 bytes (maxCredentialTypeLength,
Protocol.h:244, enforced in checkArray). The similarly named
maxCredentialsArraySize 8 (Protocol.h:247) bounds the
sfCredentialIDs array on other transactions, not this array
[FAKTA]. Field types: sfDomainID UINT256 code 34
(sfields.macro:220), sfCredentialType VL code 31
(sfields.macro:320), sfCredential OBJECT code 33
(sfields.macro:409), sfAcceptedCredentials ARRAY code 28
(sfields.macro:445) [FAKTA].
[FAKTA] Generic preflight order is tx-type feature, then
checkExtraFeatures, then preflight1 (flags stage in the model;
the full preflight1 also checks ticket/delegate/account/fee/
signing-key, documented-only here), then the specific
preflight, then preflight2, then preflightSigValidated
(Transactor.h:410-435). A disabled tx-type feature returns
temDISABLED before any array validation [FAKTA].
[FAKTA] Gate asymmetry: PermissionedDomainSet overrides
checkExtraFeatures to also require featureCredentials
(PermissionedDomainSet.cpp:31-35), so Set needs both
amendments; PermissionedDomainDelete has no override
(PermissionedDomainDelete.h:27-45; base returns true,
Transactor.h:375-379), so Delete needs only
featurePermissionedDomains. Deleting a domain therefore stays
possible if Credentials is off but PermissionedDomains is on
[ANALISIS, from the override absence].
[FAKTA] Neither transactor overrides getFlagsMask, so only
universal flags (tfFullyCanonicalSig, tfInnerBatchTxn) are
allowed; any other flag bit is temINVALID_FLAG at preflight1
(Transactor.h:297-299,425; TxFlags.h:60-63) [FAKTA].

## S2. Accepted-credentials array: checkArray and makeSorted

[FAKTA] Set preflight delegates array validation to
credentials::checkArray with maxSize 10
(PermissionedDomainSet.cpp:40-45; CredentialHelpers.cpp:
276-318). Order inside checkArray: size first (empty ->
temARRAY_EMPTY, over 10 -> temARRAY_TOO_LARGE), then per
element in transaction order: zero issuer ->
temINVALID_ACCOUNT_ID, empty or over-64-byte type ->
temMALFORMED, duplicate (issuer, type) pair -> temMALFORMED
(duplicate key is sha512Half(issuer, type),
CredentialHelpers.cpp:308) [FAKTA]. Consequences: an 11-element
array with a bad first element reports temARRAY_TOO_LARGE, not
the element error; same issuer with different types and same
type from different issuers are both fine [ANALISIS, branch
order].
[FAKTA] After checkArray, Set preflight rejects a present but
zero sfDomainID with temMALFORMED; absent means create
(PermissionedDomainSet.cpp:47-49). The array error therefore
wins over the zero-domain error [ANALISIS, branch order].
[FAKTA] Delete preflight is only the zero check on the
required sfDomainID: zero -> temMALFORMED, anything else
tesSUCCESS (PermissionedDomainDelete.cpp:27-35). Existence and
ownership are preclaim, not preflight [FAKTA].
[FAKTA] Storage is always sorted: doApply runs
credentials::makeSorted over the transaction array and rebuilds
sfAcceptedCredentials from the resulting std::set of
(issuer, type) pairs (PermissionedDomainSet.cpp:91-100;
CredentialHelpers.cpp:263-274). Unsorted transaction input is
accepted and normalized; ordering is issuer first, then type
bytes [FAKTA]. makeSorted returns an empty set on any duplicate
(CredentialHelpers.cpp:269-271), but that path is unreachable
from Set because checkArray already rejected duplicates; the
empty-set signal is instead consumed by the invariant (S7)
[ANALISIS].
[FAKTA] No credential need exist at Set time: preflight checks
shape only, and preclaim checks only that each issuer account
exists (S3). A domain can accept (issuer, type) pairs nobody
holds yet [ANALISIS].

## S3. PermissionedDomainSet: preclaim, create, update

[FAKTA] Preclaim order (PermissionedDomainSet.cpp:54-81):
missing sender account -> tefINTERNAL; then each accepted
credential's issuer account must exist, in transaction order,
else tecNO_ISSUER; then, only for update, the domain must exist
(tecNO_ENTRY) and be owned by the sender (tecNO_PERMISSION).
Issuer existence is therefore checked before domain existence
or ownership, and also on create [ANALISIS, branch order].
[FAKTA] Create (no sfDomainID): reserve is
accountReserve(ownerCount + 1) = reserve base + (ownerCount+1)
* increment (Fees.h:49-53); balance strictly below reserve ->
tecINSUFFICIENT_RESERVE, equality passes
(PermissionedDomainSet.cpp:116-120). The domain ID is the
keylet hash of namespace 'm' with (account, transaction
sequence) (Indexes.cpp:96,590-594; PermissionedDomainSet.cpp:
122-123), so the ID is determined by creator and creating
sequence, not by the credential list [ANALISIS]. Both the
keylet input and the stored sfSequence use the transaction's
sfSequence verbatim (PermissionedDomainSet.cpp:122-129), so a
ticket-created domain (sfSequence 0) and any second-ticket
collision on that identity are not modelled here; see limits
[ANALISIS]. The entry is
inserted into the owner directory (tecDIR_FULL if dirInsert
fails, before owner count changes), sfOwnerNode records the
page, owner count increases by exactly 1, then the entry is
inserted (PermissionedDomainSet.cpp:124-140) [FAKTA].
[FAKTA] Update (sfDomainID present): the sorted array replaces
sfAcceptedCredentials wholesale and view().update is called;
there is no reserve check and no owner-count change, and the
array may shrink or grow within 1-10
(PermissionedDomainSet.cpp:102-111) [FAKTA]. A missing entry at
doApply is tefINTERNAL, unreachable if preclaim ran on the same
view (PermissionedDomainSet.cpp:107-108) [ANALISIS]. Updating
with the identical set succeeds as a no-op rewrite; there is
no same-value rejection [ANALISIS, by absence].
[FAKTA] By-ID keylet lookup uses the domain ID verbatim as the
ledger key (Indexes.cpp:598-601); update/delete do not
re-derive it from owner or sequence [FAKTA].

## S4. PermissionedDomainDelete

[FAKTA] Preclaim (PermissionedDomainDelete.cpp:37-53): domain
must exist (tecNO_ENTRY) and sfOwner must equal the sender
(tecNO_PERMISSION). Only the owner can delete; there is no
third-party or expired-cleanup path as with credentials
[ANALISIS, by absence].
[FAKTA] doApply (PermissionedDomainDelete.cpp:56-84) removes
the owner-directory entry (failure -> tefBAD_LEDGER), decrements
owner count by 1, and erases the entry, releasing one reserve
increment. It performs no reference/obligation check: vaults,
MPT issuances, offers or payments naming this domain ID do not
block deletion, and afterwards those references resolve to a
missing domain (S5 tecOBJECT_NOT_FOUND paths) [ANALISIS, by
absence in doApply plus S5]. The comment in validDomain states
this explicitly: "permissioned domain objects can be deleted at
any time" (CredentialHelpers.cpp:198) [FAKTA].
[FAKTA] doApply dereferences the entry and owner account
without null checks, relying on preclaim
(PermissionedDomainDelete.cpp:63-65,76-80) [FAKTA].

## S5. Membership consumption: validDomain / verifyValidDomain

[FAKTA] A subject is a domain member iff they hold an accepted,
unexpired credential whose (issuer, type) pair is in the
domain's sfAcceptedCredentials; the credential is located by
keylet::credential(subject, issuer, type) per accepted pair
(CredentialHelpers.cpp:205-211,336-344). One matching pair is
enough; non-matching, missing and unaccepted credentials are
skipped [FAKTA].
[FAKTA] Expiration is strict: expired iff parent close time >
expiration, absent expiration never expires
(CredentialHelpers.cpp:30-39). An expired matching credential
never grants membership, even if accepted, because the expired
branch is tested before the accepted flag
(CredentialHelpers.cpp:220-228) [FAKTA].
[FAKTA] validDomain (read-only, preclaim side,
CredentialHelpers.cpp:195-233): missing domain ->
tecOBJECT_NOT_FOUND; any accepted unexpired match ->
tesSUCCESS; else tecEXPIRED if any matching credential was
expired (expired is not masked by an unaccepted unexpired
match, in either order), else tecNO_AUTH. It deletes nothing
[FAKTA].
[FAKTA] verifyValidDomain (apply side,
CredentialHelpers.cpp:322-358): missing domain ->
tecOBJECT_NOT_FOUND; it first deletes expired matching
credentials via removeExpired (CredentialHelpers.cpp:41-64,
346), then any remaining accepted match -> tesSUCCESS; else
tecEXPIRED if any were deleted, else tecNO_PERMISSION. The
terminal no-match code therefore differs between the two
helpers: tecNO_AUTH (validDomain) vs tecNO_PERMISSION
(verifyValidDomain) [FAKTA].
[FAKTA] Consumers in the pinned tree: requireAuth for
domain-gated MPT issuances calls validDomain and lets an
existing MPToken override a domain error, but with no MPToken
the domain result (including tecEXPIRED/tecOBJECT_NOT_FOUND)
is returned (View.cpp:3222-3239); enforceMPTokenAuthorization
calls verifyValidDomain only when the issuance carries
sfDomainID (View.cpp:3279-3290); failure maps to tecEXPIRED
if expired credentials were deleted, else tecNO_AUTH, so a
missing domain's tecOBJECT_NOT_FOUND also collapses to
tecNO_AUTH whether or not an MPToken exists
(View.cpp:3292-3308). With no sfDomainID at all it never
calls the helper: an existing classic MPToken passes iff
lsfMPTAuthorized is set, else tecNO_AUTH, and no token is
tecNO_AUTH (View.cpp:3292-3301,3310-3320) [FAKTA].
Domain-authorized with no token proceeds to create one via
authorizeMPToken (View.cpp:3331-3347), whose reserve/creation
failures are documented-only here. Private-vault deposit
preclaim calls
validDomain and suppresses tecEXPIRED so deletion can happen
in doApply, other errors propagate, and a private vault with
no domain ID is tecNO_AUTH (VaultDeposit.cpp:112-131) [FAKTA].
Domain membership is thus an alternative authorization path,
not the only one, where an explicit token authorization exists
[ANALISIS].

## S6. Account deletion and RPC surface

[FAKTA] A permissioned domain is an account-deletion
obligation: ltPERMISSIONED_DOMAIN has no non-obligation
deleter (DeleteAccount.cpp:201-226), so an owner directory
containing one fails the scan with tecHAS_OBLIGATIONS, in scan
order, before the deletable-count limit is reached for later
entries (DeleteAccount.cpp:330-362). The domain must be
deleted explicitly first [ANALISIS].
[FAKTA] RPC: parsePermissionedDomain accepts a hex domain ID
string or an {account, seq} object deriving the keylet
(LedgerEntry.cpp:543-570) and is wired as the
`permissioned_domain` ledger_entry selector via X-macro
token-pasting over ledger_entries.macro:470
(LedgerEntry.cpp:757-766). account_objects also exposes a
`permissioned_domain` type filter (AccountObjects.cpp:227)
[FAKTA]. Parse behaviour beyond the helper body is
documented-only in this pack.

## S7. Invariant

[FAKTA] ValidPermissionedDomain (InvariantCheck.cpp:1664-1761,
registered InvariantCheck.h:613,947) runs its finalize checks
only for ttPERMISSIONED_DOMAIN_SET with tesSUCCESS; other
transactions and failed Sets pass trivially
(InvariantCheck.cpp:1720-1721). It requires the stored array
to be non-empty, at most 10, unique (makeSorted non-empty),
and already in sorted order (InvariantCheck.cpp:1723-1757)
[FAKTA]. These mirror checkArray plus the doApply sorting, so
a successful Set cannot trip it unless storage was corrupted
outside the transactor [ANALISIS]. Quirk: visitEntry's
before-branch checks the `after` entry rather than `before`
(InvariantCheck.cpp:1699-1703), so both status slots describe
the after state; on the Set-success path after is non-null, so
the duplicate check is harmless there [ANALISIS].

## S8. Exact result codes

[FAKTA] Values counted from TER.h enum anchors:
temMALFORMED -299 (TER.h:87), temINVALID_FLAG -276 (TER.h:111),
temDISABLED -273 (TER.h:114), temINVALID_ACCOUNT_ID -268
(TER.h:119), temARRAY_EMPTY -253 (TER.h:140),
temARRAY_TOO_LARGE -252 (TER.h:141), tefBAD_LEDGER -195
(TER.h:170), tefINTERNAL -192 (TER.h:173), tesSUCCESS 0
(TER.h:244), tecDIR_FULL 121 (TER.h:287), tecNO_ISSUER 133
(TER.h:299), tecNO_AUTH 134 (TER.h:300), tecNO_PERMISSION 139
(TER.h:305), tecNO_ENTRY 140 (TER.h:306),
tecINSUFFICIENT_RESERVE 141 (TER.h:307), tecINTERNAL 144
(TER.h:310), tecEXPIRED 148 (TER.h:314),
tecOBJECT_NOT_FOUND 160 (TER.h:326).

## What this does not prove

- No live-network behaviour: amendment activation
  (PermissionedDomains DefaultNo, Credentials DefaultYes are
  voting defaults only), reserve base/increment values, close
  times and account states are inputs, not observations
  [ESTIMASI].
- Keylet hashing (indexHash), sha512Half duplicate keys and
  STObject/STArray serialization are not reproduced; identity
  is modelled by labels and (issuer, type) pairs.
- Directory page mechanics beyond dirInsert/dirRemove
  success/failure, signature/delegation authorization for the
  delegatable types, and generic invariants other than
  ValidPermissionedDomain are documented-only or out of scope.
- Ticket-sequence domain identity: create uses tx sfSequence
  verbatim for keylet and stored sfSequence
  (PermissionedDomainSet.cpp:122-129); ticket-created domains
  (sfSequence 0) and second-ticket collision behaviour are
  not modelled.
- Consumer paths are traced only where they call
  validDomain/verifyValidDomain (MPT requireAuth/enforce, vault
  deposit); permissioned-DEX offer/payment domain handling is
  named in S5 only by its absence from those helpers and is
  not modelled.
- The model returns pre-state on failure results, assuming
  failure does not commit in-context mutations; the one
  in-context mutation before a failure return in these
  transactors is none on the modelled paths (dirInsert failure
  precedes owner-count change; delete dirRemove failure
  precedes decrement/erase) [ANALISIS].
