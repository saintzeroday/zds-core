# Pipeline persistence boundaries

The API pipeline binds asset lookups and updates, scan runs, findings, software
inventory and authenticated-scan metadata to the request's tenant. Storage or
enrichment failures mark the job failed. Earlier successfully stored evidence
remains available; the workflow is not one database transaction.

The current asset schema has a global `UNIQUE(context, ip_address)` constraint.
It does **not** support storing the same IP and context for multiple tenants.
When a different tenant already owns that pair, the pipeline fails during asset
insertion, before port scanning or enrichment. It neither reassigns nor updates
the other tenant's asset. Supporting overlapping tenant networks requires a
separately reviewed schema migration; no such migration is part of this change.

Synthetic tests cover tenant-scoped success with distinct addresses, repeated
finding/software deduplication, authenticated metadata after successful writes,
and safe failure for a cross-tenant address collision. These tests establish
local persistence behavior, not live scanner or multi-tenant network isolation.
