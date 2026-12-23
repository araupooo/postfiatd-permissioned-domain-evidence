# CI Evidence Archive

Repository: https://github.com/araupooo/postfiatd-permissioned-domain-evidence
Evidence: `evidence/2026-12-23-permissioned-domain/`
Pinned upstream: postfiatorg/postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`
Cited runs at `43de614fd7da6ec450df95a51e3f03ce40fb3c74` (HEAD before archive);
adding this file triggers final-commit evidence run.

## Evidence run success
Run #2 ID 51221484597 https://github.com/araupooo/postfiatd-permissioned-domain-evidence/actions/runs/51221484597
Success 18s/11s job. Steps all succeeded: setup, checkout, harness, pin
fetch+rev-parse, manifest, tamper detection, clean-clone exact commit, post, complete.
Manifest after harness; harness writes only root harness-output.json.

## Tamper-abort expected failure
Run #1 ID 51221750642 https://github.com/araupooo/postfiatd-permissioned-domain-evidence/actions/runs/51221750642
Failure expected 13s/5s job, step "Tamper one byte then verify manifest (expected to FAIL)".
```
REPORT.md: FAILED
INDEX.md: OK
sha256sum: WARNING: 1 computed checksum did NOT match
harness/model.py: OK
scripts/verify-upstream-pin.sh: OK
logs/harness.json: OK
logs/harness.log: OK
clean-clone-transcript.txt: OK
Error: Process completed with exit code 1.
```
Mutation append X REPORT.md 16409->16410 expected
`5d7c876f33d1c77ffea0b32f416b275cd426679e6659dbc800524552607a0db1` altered
`df2915cf1811e56cca0c474f0fa67bbb240995b07fd9abf871b31e01ad22b579`.

Harness 47/47 overall_pass true digest
`d02517d8d6cb92936bc85fe9fa5fdd0aaf3d3e6721c0a13f65f2abff8b736c40`.
