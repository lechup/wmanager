# sign/, verify/, internal/: findings

| File | Severity | Confidence | Title |
|---|---|---|---|
| [01-new-computer-id-confirmed-by-32-bits.md](01-new-computer-id-confirmed-by-32-bits.md) | important | confirmed | A new computer is confirmed by only 32 bits of its id, which a hacked server can match with a key of its own |
| [02-update-accepts-older-release.md](02-update-accepts-older-release.md) | important | confirmed | `wmanager-sign update` takes any release signed with the trusted certificate, an older one too, under any tag |
| [03-ended-found-mark-of-removed-key-ends-a-lost.md](03-ended-found-mark-of-removed-key-ends-a-lost.md) | minor | confirmed | A found mark first seen after its signer's key was removed (it can be backdated) ends a lost computer's mark in `wireguard` and `remark` |
| [04-update-trusts-next-certificate-before-installing.md](04-update-trusts-next-certificate-before-installing.md) | minor | confirmed | `wmanager-sign update` switches to the next release certificate before the release that names it is installed |
| [05-state-server-address-has-several-spellings.md](05-state-server-address-has-several-spellings.md) | minor | confirmed | `verify.checkServer` takes several spellings of one server's address, unlike `serveraddr.Normalize` |
| [06-state-parsed-before-its-signature.md](06-state-parsed-before-its-signature.md) | minor | confirmed | `Chain.CheckState` (and wmanager-sign before it) reads a whole state before checking its signature |
| [07-job-groups-resolved-unlike-the-state.md](07-job-groups-resolved-unlike-the-state.md) | minor | confirmed | `signJob` turns a draft's groups into computers by exact case and own groups only, unlike every other place |

Covered, read whole: `verify/` (statements, assertion, COSE, chain, key proof, release, rights, actions, job values,
networks, state and its view), `sign/` (app: chain, state, job, mark, audit, wireguard, add-file, installer, releases,
update, connect, keys, sign; api; home; fido with libfido2 and Windows' WebAuthn; diff), `internal/certtag`
(Authenticode and the tag), `internal/show`, `internal/serveraddr`, `internal/tpmkey`, `internal/scriptlines`,
`internal/pkglist`, and of `internal/agentproto` the core, link, networks, SNMP, BIOS, BitLocker, firmware and
adapters; `go vet` of the three trees is clean, and the strictness of `ParseState` (duplicate and unknown members,
other number spellings, text after the value) was tried and holds. Not got to: `internal/agentproto`'s discovery,
monitor and events validators, the tests themselves, the audit log's cut rules (`judgeCut`, `SeeAudit`) beyond one
reading, the parity of `scriptlines`/`pkglist` with the payload's PowerShell beyond the secrets and run-as lines,
and anything on real hardware (libfido2, webauthn.dll, the TPM); nothing was run but `go vet` and one small
`ParseState` experiment outside the repository.
