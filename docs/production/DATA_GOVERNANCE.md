# Data governance for local production qualification

This policy is executable in `datasec/governance.go`, custody registration/export and encrypted portable backup. It is not a legal or compliance certification. Only synthetic public/internal input is authorized in this wave. Classification is assigned by trusted host policy; a request cannot downgrade customer content. Current runtime privacy screening still runs before collection/dispatch and after readback.

| Class | Storage | Encryption | Retention | Export | Backup | Deletion |
|---|---|---|---|---|---|---|
| public | tenant store | optional | 30 days | yes | yes | expiry tombstone |
| internal | tenant store | required for real data | 30 days | no | encrypted | expiry tombstone |
| customer-confidential | approved encrypted tenant store | required | 30 days proposed | no | no | approval required; acquisition denied |
| PII | approved encrypted tenant store | required | 7 days proposed | no | no | acquisition denied |
| credentials/secrets | dedicated credential vault | required | issuer controlled | no | no | revoke; acquisition denied |
| evidence | tenant custody | required for real data | 90 days minimum, protected hold | pinned verification | encrypted | protected; no automatic purge |
| logs/audit | tenant audit | required for real data | 90 days minimum, protected hold | no | encrypted | protected; no automatic purge |
| Proof receipts | tenant custody | required for real data | 90 days minimum, protected hold | pinned verification | encrypted | protected; no automatic purge |
| raw connector imports | screened process memory | no durable copy | at most 1 hour | no | no | discard |

`DataRecord` binds tenant, content SHA256, creation, exact retention deadline, protection and tombstone. Unknown classes, wrong tenant, expired unprotected records, secret export/backup and protected tombstones deny. The runtime persists this metadata in its existing trust manifest for new hardened evidence and checks it before export; public staging evidence from older profiles has no retroactive governance claim. Evidence includes sanitized canonical readback, not an arbitrary raw import archive.

Protected retention is deliberately conservative: automated deletion cannot sever Proof predecessor lineage. A tombstone hook returns metadata only; callers must persist the tombstone and remove payload atomically. There is no automatic purge of legacy SQLite tables or customer offboarding yet. Legacy API/database data is outside the hardened profile. Real customer intake remains blocked until an approved schedule, encryption-at-rest integration, lawful deletion/hold rules, and operational ownership are qualified. Filesystem 0700/0600 is access control, not encryption.

Backup policy only includes portable verified custody; generic database snapshots would contain unclassified legacy fields and embedded signing secrets. All private keys, JWTs, connector credentials, issuer state, raw input, runtime databases and transient token maps are excluded. Retention expiry prevents use of expired archives; protected source evidence remains intact. Policy/audit callbacks do not establish universal secret detection.
