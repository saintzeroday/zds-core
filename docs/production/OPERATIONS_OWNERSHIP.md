# Operating ownership

Roles below are responsibilities requiring assignment by the deployment owner. They are not claims that a staffed on-call service exists. Existing Authority still requires the configured human approver for remediation and durable one-shot execution; identity authentication alone never grants effects. Service, agent, runtime tool and human principals remain separate.

| Operation | Requester | Approver | Executor | Reviewer |
|---|---|---|---|---|
| identity mapping/onboarding | customer owner | identity administrator | identity service | security reviewer |
| key rotation/revocation | security operator | identity administrator | IdP/KMS custodian | audit reviewer |
| connector enrollment/rotation | customer owner | security administrator | connector operator | security reviewer |
| customer offboarding/deletion | customer owner | data governance owner | platform operator | audit reviewer |
| backup | platform operator | data governance owner | backup operator | recovery reviewer |
| restore | incident commander | security + data governance owners | recovery operator | independent recovery reviewer |
| Proof verification | auditor | evidence custodian | verification operator | independent auditor |
| alert triage/connector failures | monitoring operator | incident commander | service operator | incident reviewer |
| disk exhaustion | monitoring operator | platform owner | service operator | reliability reviewer |
| failed migration | service operator | release owner | recovery operator | independent release reviewer |
| incident response/emergency shutdown | security operator | incident commander | platform operator | incident reviewer |
| deployment approval | release owner | accountable deployment owner | deployment operator | independent security/reliability reviewers |
| rollback | incident commander | release owner | deployment operator | recovery reviewer |
| audit review | evidence custodian | security owner | independent auditor | accountable deployment owner |

Fail closed on missing identity/JWKS, invalid custody, exhausted storage or ambiguous execution. Disable environment/connector/principal through the authenticated administrative surface; stop the process for emergency isolation. Preserve failed evidence before repair. Never reset an execution claim merely to retry an unknown side effect. Inspect the actual target independently and require a new approved task identity where policy permits.

Only one local process owns a runtime directory. A non-owner exits before serving, so it is not ready and cannot schedule collection, approve or execute. A replacement must acquire the lock and pass the same database/custody/identity checks. Multi-host live sharing of SQLite or the embedded ledger is unsupported; move only reviewed closed state under an explicit fenced migration procedure. Backup evidence verification does not restore execution authority.

No production deployment, key escrow setup, enterprise account changes, customer data access or publishing is authorized by these runbooks. The local qualification wave does not assign actual personnel or service-level objectives.
