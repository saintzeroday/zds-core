# AD assessment coverage

`CollectADData` records explicit per-check coverage in `ADData.Coverage`.
`RunADScan` assesses only checks whose normalized prerequisites are marked
complete. Omitted coverage, failed collection and unsupported mappings produce
`not_assessed`. Missing numeric LDAP attributes do not become known zero.

The current LDAP collector supports checks on observed user account-control
flags, explicit user encryption attributes, domain password-policy attributes,
the krbtgt password timestamp, and computer unconstrained-delegation flags.
These describe the returned directory snapshot under the bind account's visibility;
they do not establish complete effective permissions or endpoint security.

The following remain unavailable in live assessment:

- Effective privileged membership, domain-wide inactivity and built-in account
  identity: current adminCount/name/single-controller logon heuristics are insufficient.
- GPO/SYSVOL settings, LAPS, SMBv1 and spooler state: LDAP extension identifiers,
  SPNs and OS labels do not establish the requested settings or running services.
- AdminSDHolder/domain-root effective ACLs and RBCD permissions: required
  security descriptors are not normalized into an effective authorization result.
- LDAP signing, channel binding, anonymous policy and tombstone policy: the
  collector does not retrieve their prerequisites.
- Certificate-service exploitation checks: raw LDAP templates/CA objects do not
  establish enrollment permissions, parsed ACLs, CA policy flags or enrollment
  endpoint protections. A denied/failed ADCS query never proves ADCS is absent.

The existing trust-relation data field has no registered check; this pass adds
neither a trust claim nor a new probe. These gaps require verified collection and
normalization contracts before coverage may be enabled.

Every registered check appears in the result. Unknown checks are counted
separately from passed and failed checks. Overall and affected category scores
are `-1` when incomplete, including check errors or unavailable-warning results.
Known findings remain visible. Result rows and uncertainty survive storage; the
unknown count is derived from persisted total/passed/failed counters.

Callers supplying normalized snapshots must explicitly declare per-check
coverage. Synthetic unit fixtures declare coverage for their supplied values;
they are not evidence that the live LDAP collector implements those mappings.
Direct check-function tests exercise individual predicates; production callers
should use `RunADScan` so coverage and aggregate handling apply.

Explicit encryption attribute zero also remains unknown: effective defaults must
be resolved before claiming RC4/DES absence. Microsoft documents fallback to KDC
defaults when the attribute is unset; the current hardening transition additionally
means defaults must not be assumed from an old release. See [Microsoft's RC4
assessment guidance](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
and [Microsoft's explanation of unset/zero attributes](https://www.microsoft.com/en-us/windows-server/blog/2025/12/03/beyond-rc4-for-windows-authentication/),
reviewed September 9, 2026 UTC.
