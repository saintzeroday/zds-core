# Microsoft 365 evidence contracts

Reviewed against Microsoft documentation on 2026-09-09 UTC. This describes
configuration assessment, not a live sign-in test or proof of recipient-wide
mail protection. Core never runs PowerShell or authenticates during import.

`ImportM365Evidence(io.Reader)` accepts one JSON document, at most 64 MiB,
with schema version 1, a tenant UUID, an RFC3339 collection timestamp and
named datasets. Arrays contain the entire unfiltered collection, including
all pages. An omitted dataset, `complete:false`, missing required property,
unknown enum or unresolved reference keeps dependent checks `not_assessed`.
Errors include dataset names, not response bodies. A complete flag attests to
operator collection coverage; it is not cryptographic provenance or freshness.
Use one tenant and one collection run per envelope. Never add credentials.

```json
{
  "schema_version": 1,
  "tenant_id": "11111111-1111-4111-8111-111111111111",
  "collected_at": "2026-09-08T12:00:00Z",
  "datasets": {
    "audit_log": {
      "source": "exchange-online-powershell",
      "complete": true,
      "data": {"UnifiedAuditLogIngestionEnabled": true}
    }
  }
}
```

Collection timestamps and tenant ID survive in the normalized configuration.
An old export describes its recorded state; import does not claim current state.
The test fixture in `normalization_test.go` demonstrates an entire synthetic
export mapping through all 18 checks.

## Graph collections

Use `source:"graph-v1.0"`. Array data is the concatenation of each page's
`value`, not the Graph page wrapper. Follow all `@odata.nextLink` pages before
attesting completeness. Singletons use their object directly.

| Dataset | v1.0 relative endpoint / object | Meaning and requirements |
| --- | --- | --- |
| `users` | `users?$select=id,displayName,userPrincipalName,userType,accountEnabled` | IDs must be unique; accountEnabled and Member/Guest userType must be explicit. |
| `conditional_access` | `identity/conditionalAccess/policies` | Original nested conditions and grantControls. Include all policies, including disabled/report-only. |
| `directory_role_assignments` | `roleManagement/directory/roleAssignments?$expand=principal` | Active assignments, principal ID/type, roleDefinitionId and directoryScopeId. Eligible but inactive PIM assignments are not active administrators. |
| `role_group_members` | `groups/{id}/transitiveMembers` for each assigned group | Object mapping each group ID to its complete member array. User IDs must join the user inventory; service principals are not counted as user administrators. A null array is incomplete. |
| `registration_details` | `reports/authenticationMethods/userRegistrationDetails` | Every active Member must appear with isSsprEnabled. isMfaRegistered is retained separately and never becomes MFA enforcement. |
| `security_defaults` | `policies/identitySecurityDefaultsEnforcementPolicy` | Explicit isEnabled boolean. |
| `sharepoint_settings` | `admin/sharepoint/settings` | Explicit supported sharingCapability; describes the tenant setting, not an enumeration of sites. |

The live collector now requests users, security defaults, SharePoint, conditional
access, active role assignments, assigned-group members and registration reports.
Existing HTTPS authority pinning, redirect refusal, pagination/record/body limits
and cancellation apply. Role-group collection additionally bounds the combined
member count and number of group requests. Permission-denied responses do not
discard successfully collected independent datasets.

CA scope requires explicit include/exclude user and application collections.
Only a mandatory MFA grant (`AND`, or the sole `OR` alternative) can satisfy
an MFA requirement. Authentication strengths must declare
`requirementsSatisfied:"mfa"`; an unexpanded relationship must be resolved via
`policies/authenticationStrengthPolicies/{id}`. The live collector resolves and
caches these relationships within request/byte limits; offline exporters must
include the resolved object. Unknown active conditions or grants remain
unassessed. Disabled and report-only policies do not enforce anything.

Tenant-wide MFA requires all users/applications, all client types, no exclusions
and no additional risk/location/device/platform conditions. Legacy blocking
requires an actual block grant over the broad scope and both legacy client types
(`exchangeActiveSync`, `other`) or all clients. Restricted policies do not prove
universal coverage. Core does not simulate unions of scoped policies, group
conditions or arbitrary sign-in contexts. Guest restriction needs an actual
mandatory MFA/compliance/block grant over broad resource scope.
IAM-005 requires nonempty configured user and resource targets. Conditions or
exclusions whose effect is unresolved remain unassessed; empty/None targets do
not establish a compliant-device requirement.

Global administrator identity uses the documented role template ID, including
group-derived active assignments. Admin MFA passes only where security defaults,
a sufficiently broad CA policy, or explicit per-user enforcement proves a
requirement. Missing proof stays unassessed; it is not inferred from registration.
SSPR reports policy eligibility for all assessed active members, not registration
readiness or a successful password reset.

Optional `per_user_mfa` uses `source:"graph-beta-snapshot"`, with an object keyed
by user ID whose values are exported `/beta/users/{id}/authentication/requirements`
objects. Every active administrator must be present. Only
`perUserMfaState:"enforced"` establishes per-user enforcement; `enabled` and
`disabled` do not establish absence of CA MFA. Core makes no live beta calls.
Microsoft identifies this API as preview; explicit snapshots preserve that
distinction instead of depending on it silently in production collection.

Sources: [CA conditions](https://learn.microsoft.com/en-us/graph/api/resources/conditionalaccessconditionset?view=graph-rest-1.0),
[CA user scopes](https://learn.microsoft.com/en-us/graph/api/resources/conditionalaccessusers?view=graph-rest-1.0),
[grant controls](https://learn.microsoft.com/en-us/graph/api/resources/conditionalaccessgrantcontrols?view=graph-rest-1.0),
[authentication strength](https://learn.microsoft.com/en-us/graph/api/resources/authenticationstrengthpolicy?view=graph-rest-1.0),
[role assignments](https://learn.microsoft.com/en-us/graph/api/rbacapplication-list-roleassignments?view=graph-rest-1.0),
[transitive membership](https://learn.microsoft.com/en-us/graph/api/group-list-transitivemembers?view=graph-rest-1.0),
[registration properties](https://learn.microsoft.com/en-us/graph/api/resources/userregistrationdetails?view=graph-rest-1.0),
[per-user preview states](https://learn.microsoft.com/en-us/graph/api/authentication-get?view=graph-rest-beta).

## Exchange Online exports

Use `source:"exchange-online-powershell"`. Run read-only exports in an already
authorized **Exchange Online** session. In particular, do not substitute a
Security & Compliance session for the audit export: Microsoft documents that its
unified-ingestion value is always false there. Use terminating errors, export
unfiltered collections with unlimited result size where the cmdlet supports it,
and omit failed datasets instead of marking an empty error result complete.

| Dataset | Read-only cmdlet | Required projected fields |
| --- | --- | --- |
| `accepted_domains` | `Get-AcceptedDomain` | Array: DomainName as string. No wildcards. |
| `dkim` | `Get-DkimSigningConfig` | Array: Domain string, Enabled boolean; must cover each accepted domain. |
| `transport_rules` | `Get-TransportRule -ResultSize Unlimited` | Array: Identity string, Name, State string, Mode string, SetSCL integer/null, RedirectMessageTo array of resolved SMTP addresses. |
| `anti_phish_policies` | `Get-AntiPhishPolicy` | Array: Identity/Name strings, IsDefault boolean, PhishThresholdLevel integer, EnableTargetedUserProtection, TargetedUsersToProtect array, EnableTargetedDomainsProtection, TargetedDomainsToProtect array, EnableOrganizationDomainsProtection, EnableMailboxIntelligence, EnableMailboxIntelligenceProtection booleans. |
| `anti_phish_rules` | `Get-AntiPhishRule` | Array: Identity, State and AntiPhishPolicy strings. Policy reference must equal exported policy Identity. |
| `safe_attachment_policies` | `Get-SafeAttachmentPolicy` | Array: Identity string, Enable boolean, Action string. |
| `safe_attachment_rules` | `Get-SafeAttachmentRule` | Array: Identity, State and SafeAttachmentPolicy strings; resolved policy reference. |
| `audit_log` | `Get-AdminAuditLogConfig` | Object: UnifiedAuditLogIngestionEnabled boolean. |

Keep arrays as arrays even for zero or one result. PowerShell enums and identity
objects must be projected to strings before `ConvertTo-Json -Depth 20`; booleans
must remain booleans. A practical pattern is:

```powershell
$ErrorActionPreference = 'Stop'
$audit = Get-AdminAuditLogConfig -ErrorAction Stop |
    Select-Object UnifiedAuditLogIngestionEnabled
$dkim = @(Get-DkimSigningConfig -ErrorAction Stop | ForEach-Object {
    [ordered]@{ Domain = [string]$_.Domain; Enabled = $_.Enabled }
})
$accepted = @(Get-AcceptedDomain -ErrorAction Stop | ForEach-Object {
    [ordered]@{ DomainName = [string]$_.DomainName }
})
# Place these objects under each dataset's data field; serialize the envelope
# once, after all requested commands have succeeded.
```

For policy joins, a stable projection is policy `Identity = [string]$_.Name`
and rule reference equal to the referenced policy's resolved Name (using
`Get-AntiPhishPolicy -Identity ...` or `Get-SafeAttachmentPolicy -Identity ...`).
Do not stringify an unresolved complex identity object and assume it matches.
For each transport redirect recipient, resolve `Get-Recipient -Identity ...`:
use ExternalEmailAddress when present (strip the SMTP prefix), otherwise
PrimarySmtpAddress. Any unresolved recipient must make the forwarding dataset
incomplete. Empty RedirectMessageTo is `[]`, not null.

Transport rule Mode must be Enforce for its actions to count. SetSCL=-1 means
spam bypass. Redirect addresses are classified against the complete accepted
domain list. EMAIL-002 assesses transport redirects only; mailbox forwarding,
outbound spam policies and remote-domain interactions are separate evidence and
are not claimed as assessed. Spam-bypass assessment can still run when recipient
resolution is unavailable.

Anti-phishing activation comes from rule State; the default policy is always
active. Policy Enabled is reserved/internal and is deliberately ignored.
Impersonation flags require their relevant target lists or mailbox intelligence
prerequisites. Safe Attachments needs both an enabled rule and an enabled policy
with a protective action; monitoring-only Allow does not pass. These checks
establish configured protections, not recipient precedence or tenant-wide
coverage. Include preset/built-in policies and rules in the export; if your
management endpoint omits their applicability, leave coverage incomplete.

Sources: [transport rules](https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/get-transportrule?view=exchange-ps),
[DKIM](https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/get-dkimsigningconfig?view=exchange-ps),
[anti-phishing policy semantics](https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/new-antiphishpolicy?view=exchange-ps),
[default and custom activation](https://learn.microsoft.com/en-us/defender-office-365/anti-phishing-policies-mdo-configure),
[Safe Attachments](https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/set-safeattachmentpolicy?view=exchange-ps),
[audit collection caveat](https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/get-adminauditlogconfig?view=exchange-ps).

## Teams exports

Use `source:"microsoftteams-powershell"`. The tenant has one effective Global
configuration. Export objects with booleans preserved:

```powershell
$federation = Get-CsTenantFederationConfiguration -ErrorAction Stop |
    Select-Object @{n='Identity';e={[string]$_.Identity}},
        AllowFederatedUsers,AllowTeamsConsumer,AllowTeamsConsumerInbound
$client = Get-CsTeamsClientConfiguration -Identity Global -ErrorAction Stop |
    Select-Object @{n='Identity';e={[string]$_.Identity}},AllowGuestUser
```

Use `teams_federation` and `teams_client` respectively. Missing booleans remain
unknown; teamsAppSettings is not an access-policy source. Enabled federation,
consumer or inbound consumer access is reported as permitted by tenant configuration,
not proven effective communication. Guest access enabled without complete CA
evidence remains unassessed for restrictions. Core does not infer restrictive
domain allowlists, cross-tenant trust or recipient-specific effective access.
The retired AllowPublicUsers property is ignored: Microsoft ended Skype Consumer
interoperability on May 5, 2025. Export the current inbound-consumer flag instead.

Sources: [current federation controls and retirement](https://learn.microsoft.com/en-us/powershell/module/microsoftteams/set-cstenantfederationconfiguration?view=teams-ps),
[federation settings](https://learn.microsoft.com/en-us/powershell/module/microsoftteams/get-cstenantfederationconfiguration?view=teams-ps),
[Teams client configuration](https://learn.microsoft.com/en-us/powershell/module/microsoftteams/get-csteamsclientconfiguration?view=teams-ps).
