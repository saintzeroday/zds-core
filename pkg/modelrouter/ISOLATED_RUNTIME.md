# Enforced isolated process inference

`IsolatedProcessProvider` runs an operator-approved **CPU ELF executable** and one
model file through an explicit Core JSON IPC. It adds no service, GPU runtime,
model download, or compatibility claim for Ollama or another existing server.
The executable must implement this protocol itself or be an operator-supplied
wrapper that does. A synthetic test executable demonstrates the boundary; it is
not a language model or evidence of model quality.

On Linux, every completion invokes the fixed system `/usr/bin/prlimit` and
`/usr/bin/bwrap`. Bubblewrap creates mandatory network, PID, user and other
namespaces, disables further user namespaces, drops capabilities, starts a new
session and kills the sandbox when its parent dies. Environment variables are
cleared. The host root, home, run directory, resolver, application databases and
GPU devices are not mounted. Only pinned read-only descriptors for the executable
and model, standard library directories (`/lib`, `/lib64`, `/usr/lib`,
`/usr/lib64` when present), a fresh proc/dev and temporary filesystem are exposed.
The host OS, these installed libraries, and sandbox tooling remain trusted.
Executable/model paths must be absolute regular files, not symlinks at their final
component. They remain pinned until the provider is closed.

No arbitrary sandbox flags, environment passthrough, shell command strings or
additional host mounts are accepted. Application-level tools are unsupported.
Missing tooling, namespace setup failure, non-Linux platforms, invalid configuration
or protocol output fail closed. There is no unsandboxed fallback.

Default limits are 30 seconds wall time, 10 seconds CPU time, 4 GiB virtual address
space, 128 processes/threads per user, 64 open descriptors, no core files, and a
64 MiB temporary filesystem/file-size limit. CPU and address-space limits are hard
per-process rlimits, not aggregate cgroup accounting. The hard process limit is
applied by a fixed read-only `/app/prlimit` after bubblewrap creates the user/PID
namespaces, before any runtime code executes. Applying it to the outer launcher
counted desktop threads and prevented namespace startup on a busy host. The other
limits still wrap the entire launch. Real integration checks verify the same
128-process/thread hard limit inside the sandbox. Thread hints constrain Go,
OpenMP, OpenBLAS and MKL to two threads. A provider serializes requests. Configurable
wall/CPU limits cannot exceed 120 seconds; address space must be 256 MiB–64 GiB.
These bounds are intentionally independent of a model's theoretical context size.

Input and stdout are each capped at 1 MiB, stderr at 16 KiB. Overflow cancels the
process; stderr is discarded and error text contains only bounded categories or
exit codes. Parent environment variables, prompts and output are not logged by
this provider. The caller controls whether returned text is shown or retained.

## Trusted classification and CLI configuration

Ordinary `WithClassification` still rejects `RESTRICTED` and `OFFLINE_ONLY`.
`WithIsolatedClassification` can authorize those classes only for the exact
constructed process-provider instance and approved provider policy. It intersects
parent allowlists, refuses reclassification, and cannot repair an invalid parent.
The router checks that exact instance before dispatch and rejects configurable
PromptGuard scanners in an isolated scope because they may independently do I/O.
Naming an HTTP provider `local` or embedding an interface cannot confer isolation.

`agent-chat` and `model-test` accept this explicit trusted config:

```json
{
  "providers": {
    "isolated_process": {
      "enabled": true,
      "default_model": "approved-cpu-model",
      "isolated": {
        "executable": "/absolute/path/to/approved-core-ipc-runtime",
        "model_file": "/absolute/path/to/approved-model-file",
        "model_id": "approved-cpu-model",
        "args": [],
        "timeout_seconds": 30,
        "cpu_seconds": 10,
        "address_space_bytes": 4294967296
      }
    }
  },
  "classification_policy": {
    "RESTRICTED": ["isolated_process"],
    "OFFLINE_ONLY": ["isolated_process"]
  }
}
```

```sh
go run -mod=vendor ./cmd/agent-chat -config approved-models.json -classification OFFLINE_ONLY -providers isolated_process
go run -mod=vendor ./cmd/model-test -config approved-models.json -classification RESTRICTED -providers isolated_process -prompt 'Operator-approved request'
```

The CLI creates and registers the same bound process provider and closes its
pinned descriptors on exit. Other providers are not constructed for this scope.
Existing optional audit database/tenant controls still apply; explicitly enabling
an audit sink writes metadata in the host application, outside the model sandbox.
A controller needs a runtime that can honor its structured intent prompts.
Restricted/offline `model-eval` remains unsupported: its measurement wrapper is not
the exact bound runtime instance, and identity checks are not weakened for it.

## IPC version 1

Each process receives one JSON object on stdin, followed by EOF. The model path
inside the sandbox is always `/model/weights`. Arguments are fixed operator config,
not model output. Example request:

```json
{"version":1,"model_path":"/model/weights","model_id":"approved-cpu-model","messages":[{"role":"user","content":"Synthetic fixture"}],"options":{"model":"approved-cpu-model","max_tokens":512}}
```

The executable returns exactly one JSON object on stdout and exits successfully:

```json
{"version":1,"content":"Synthetic response","stop_reason":"stop"}
```

Optional `usage` must include nonnegative `prompt_tokens`, `completion_tokens` and
`total_tokens` with a consistent sum. Omit it when unavailable; explicit all-zero
counts are distinguishable from missing counts. Tool calls, unknown fields,
unsupported versions, missing content, extra output or partial usage are errors.
`json_schema`, temperature and stop options use the existing `CompletionOptions`
fields; the operator runtime must implement supported options correctly.

## Verification and limits

Normal Linux tests re-execute the small test ELF through the **real** installed
bubblewrap, verify a different network namespace and failed connection to a live
host loopback listener, confirm hidden synthetic host files/home/environment,
read-only model access, and inspect hard resource limits. They also exercise
oversized output, invalid IPC, cancellation and capability identity. No real model
or credential is needed. Namespace unavailability fails the execution test; absent
required tooling is an explicit test skip, never proof of isolation.

The actual subprocess integration test is excluded under `-race` because Go's race
runtime needs an enormous virtual shadow mapping incompatible with the production
address-space ceiling. Policy/configuration tests remain race eligible. Run the
normal process test separately; a race-only pass does not verify the process boundary.

This is an OS-enforced model process boundary, not protection against a compromised
host kernel or administrator, a retention contract, or proof of real model quality.

Primary references verified against installed bubblewrap 0.12.0 and `prlimit --help`:
[bubblewrap security model](https://github.com/containers/bubblewrap/blob/v0.12.0/README.md),
[bubblewrap options](https://github.com/containers/bubblewrap/blob/v0.12.0/bwrap.xml),
[prlimit](https://man7.org/linux/man-pages/man1/prlimit.1.html).
