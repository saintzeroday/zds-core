# Hard interruption coverage and recovery boundaries

This wave uses disposable Linux processes and synthetic state. `SIGKILL` is a
process-loss approximation, not evidence about physical power removal, drive
cache flushing, controller failure, filesystem corruption, remote storage or
multi-host durability. Classification is per observed boundary, never a blanket
claim that Core recovers every interrupted operation.

## SQLite transaction boundaries

`store/production_interruption_test.go` starts a fresh copy of the Go test binary
against a `t.TempDir` database. The child registers a SQLite scalar function and
uses temporary triggers to pause **inside the existing store transaction**,
after specified writes and before commit. An inherited pipe tells the parent
that the boundary was reached; another pipe blocks the child until the parent
sends SIGKILL. No scheduling sleeps or randomized kill timing establish the
boundary. Test-only triggers and functions do not modify production schemas or
store code. Every recovery reopens the database and checks SQLite integrity and
foreign keys.

| Selected boundary | Assertions after restart | Conditional classification if test passes |
| --- | --- | --- |
| `CompareAndSwapExecution` after terminal execution and workflow-counter writes | Both writes rolled back; exact CAS retry commits once; stale retry conflicts | `AUTO_RECOVERABLE` for this persistence transaction; no external workflow action exercised |
| `ImportNetworkAssessment` after report, findings and finding-ID linkage writes | Neither report nor findings partially survives; import retry succeeds and repeated input deduplicates; tenant isolation persists | `AUTO_RECOVERABLE` for the existing transactional import, not its network acquisition |
| `LocalExecution.Run` after fixed SHA256 fixture action/validation and during terminal result insertion | Prior durable one-shot claim remains; terminal result and paired audit roll back; fresh authority/execution handle denies redispatch before any command starts | `FAILS_CLOSED_REPAIR_REQUIRED`: prior effect is ambiguous to durable terminal custody, never silently replayed or called successful remediation |
| Actual migration 39 after DDL and version-row insertion | Both DDL and version roll back; version remains 38; normal `Open` reruns the existing forward migration | `AUTO_RECOVERABLE` for this selected transactional migration, not arbitrary future migrations |

The remediation test invokes the existing execution manager, Authority grant and
one-shot reservation path with the fixed harmless local SHA256 backend. Its
journal proves the action and validation completed before the interrupted
terminal SQL transaction. It does not execute a real customer remediation, and
does not pretend a lost terminal result is an independently verified success.
The operator must preserve the database/journal, keep the claim consumed, inspect
actual target state independently and perform the established review/Proof
process. A fresh request requires separate authorization; deleting a claim or
reusing a request ID is not a recovery procedure.

The migration fixture is built from unchanged production migrations 1–38; the
interrupted step calls the actual migration implementation. This validates the
selected forward transaction. A failed integrity check or inconsistent migration
state must stop startup and be handled from trusted recovery material, not
silently repaired by dropping schema or editing version rows.

## Other lifecycle boundaries

The runtime's separate interruption checks cover Proof/evidence persistence,
partial backup output, process ownership and replacement. Their exact results
and classifications belong to the current run validation record. Neither these
SQLite tests nor an evidence-only restore establish an operational restoration
of the complete runtime, signing keys, revocation feeds, workflow authority or
customer state. Those remain explicit qualification gaps until exercised.

## Evidence status

This document defines the selected checks and their interpretation. Passing
counts and command output must come from the current run's test evidence; the
presence of this document is not a test result. Tests must run in the disposable
local environment with no customer data, production credentials or real target
operations. Initial failures and limitations must remain in that record.
