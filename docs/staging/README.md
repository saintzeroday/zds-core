# Controlled staging runtime

`zds-core staging` is a foreground, disposable Linux profile of the existing Core binary. It connects the existing authentication, connector registry, Guardian/Authority, SQLite, Assessment, workflow and SaintChain modules. It does not run the broad legacy server or install a service.

The profile admits one tenant/environment, four distinct short-lived signed principal kinds, one fixed loopback configuration collector/effect and two bounded local import adapters. The existing Graph implementation checks admission and ownership before the scenario initializes its private directory. Trusted local files and parent admission are authority inputs; this is not a remote IdP or same-account filesystem security boundary.

Every staged connector/effect uses the shared classification/privacy gate before authorization. Raw import bytes and decoded normalized findings are screened before storage. Workflow execution accepts only the fixed manual trigger. The default policy denies secrets and unknown classes, redacts supported PII, and retains bounded identifier/digest audit records. Optional token restoration is process-local. This is a bounded policy implementation, not a universal secret detector or a global interception layer for legacy Core paths.

Assessment retains each baseline and subsequent observation with sanitized input hashes and Proof receipts. Creation-time trust pins are compared with the verified live ledger; each SaintChain block's rotated signer is retained separately. Offline export verifies exact artifact inventory, hashes, Graph binding and complete predecessor chains using separately retained pins. Incomplete or changed custody stops startup/readiness and needs offline inspection.

The only write effect is human-approved restoration of the synthetic loopback configuration. Existing durable grants, approval, one-shot claim, independent readback and Finding Proof govern that action. Restart restores an uncompleted proposal; it does not reset an execution claim or replay a claimed action. The target endpoint itself is a trusted unauthenticated fixture confined to the isolated namespace.

See [deployment and rollback](DEPLOYMENT.md), [validation and limitations](VALIDATION.md), and [import adapter scope](../../connector/staging/README.md). `scripts/staging-scenario.py` is a finite acceptance runner; `scripts/package-staging.py` emits the reproducible bundle. Both are operated within the authorized staging task, not background automation.
