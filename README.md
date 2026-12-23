# Postfiatd permissioned domain evidence pack

PermissionedDomainSet (accepted-credentials array bounds,
duplicate/sorting rules, create vs update, reserve on create
only, issuer-existence and owner checks),
PermissionedDomainDelete (owner-only, reserve release, no
reference check), membership consumption via
validDomain/verifyValidDomain (accepted + unexpired matching
credential, expiration and terminal-code split), the
ValidPermissionedDomain invariant, account-deletion obligation,
and negative cases with exact result codes and branch order,
at a pinned commit.
Evidence: `evidence/2026-12-23-permissioned-domain/`
(REPORT.md, INDEX.md, harness/model.py,
scripts/verify-upstream-pin.sh, unedited logs, MANIFEST.sha256,
local-copy transcript; the genuine clean-clone check runs in CI,
not in that transcript). CI: harness, upstream pin, manifest,
tamper detection, clean clone; separate tamper-abort
expected-failure workflow.
`ci-evidence.md` at the repository root is a placeholder in this
initial pack: it claims no run IDs or conclusions, and is
completed with the archived CI run evidence (run IDs,
conclusions, key step output, including a run at the final
submitted commit) only after the CI runs complete on the
published repository.
