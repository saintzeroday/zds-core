# Open Vault metadata and storage dry run

Session 04 implements an additive catalog in `pkg/modelrouter` and the existing
Core binary's `model-catalog scan` / `model-catalog plan` commands. Owner/base:
[Core ownership ADR](../core-contracts/OWNERSHIP_ADR.md). The evaluation registry,
provider routing, credential vault, store and model defaults remain independent.

The commands output bounded JSON to stdout. They have no model downloader,
activation command, subprocess launcher, timer installation or retention deletion.
Every catalog and plan says `dry_run=true`, with download, activation and schedule
disabled. A successful command can contain only exclusions; inspect `planned_items`
and each disposition. A storage fit neither reserves disk nor grants download rights.

## Provider contract checked September 16, 2026

Hugging Face's [Hub API documentation](https://huggingface.co/docs/hub/api)
points to its current API reference. Its [official client source](https://github.com/huggingface/huggingface_hub/blob/main/src/huggingface_hub/hf_api.py)
implements `model_info` with
`GET https://huggingface.co/api/models/{repository}/revision/{ref}?blobs=true`.
The [ModelInfo reference](https://huggingface.co/docs/huggingface_hub/package_reference/hf_api#huggingface_hub.hf_api.ModelInfo)
describes resolved `sha`, optional config/card data, access flags and siblings.
The same official source documents per-file size, Git object ID and LFS metadata
as optional file details. This implementation uses a small Go HTTP adapter;
it neither installs nor runs the Python client.

One response per unique explicit target, sequentially; at most eight targets,
20 seconds per request and 90 seconds per scan. No retries, pagination, proxy
environment, authentication/token cache, cookies or redirects. Only the fixed
HTTPS metadata authority is reachable. Response content must be JSON; compressed,
paginated, oversized and non-200 responses fail. Model-card links and all other
provider strings are data. Resolve/blob URLs are never fetched. No model inference
or remote model code is involved.

## Records, scope and limitations

Version 1 supports **whole repository snapshots only**: every returned sibling,
including alternate formats, shards, tokenizer/configuration and ancillary files.
This can overestimate the space needed by a minimal runnable variant. It avoids
guessing which shards/support files can be omitted. More than 256 files is an
error, never a truncated complete manifest. Missing sibling lists/sizes produce
unknown totals and cannot enter a plan. Known totals use checked integer addition.

Architecture/dtype/parameter count/library claims come only from API metadata;
missing fields remain `unknown` or null. Format is the repository snapshot;
quantization remains unknown unless explicitly present in metadata. All measured
runtime compatibility is `untested`. Python files or an auto-map declaration
conservatively block planning; their absence alone does not certify compatibility.
Trusted review must also say remote code is not required for the planned item.

License identifier/link, complete card metadata/restrictions, access state and
review state remain explicit. No license text is fetched, so its text hash is
null. Unknown licensing, gated/private/disabled/unknown access or absent local
permission excludes the item. Review here concerns this storage plan, not legal
certification, model quality or runtime eligibility.

The exact response bytes get `metadata_sha256`. Each manifest entry retains a
provider-declared LFS SHA-256 or **Git blob SHA-1**, whose digest includes the Git
object header. An LFS pointer's Git ID is not substituted for its payload checksum.
Unknown checksums block planning. No declared checksum has been verified against
payload bytes. Catalog IDs bind provider/repository/resolved revision/variant;
observation digests also bind metadata, requested ref, restrictions and provenance.
Only acquisition time is omitted from the content digest. A changed response body
invalidates previous approval, even if the change was harmless. Identical records
deduplicate; conflicting observations of one item are retained and all excluded.

Local availability remains `unknown`, with an explicit not-inspected reference;
every candidate consumes its full expected size. No filename/cache hit, including
the historically observed local Qwen GGUF, earns a verified-local discount. Explicit
selected-local-file measurements are available in the separate report described
below; the catalog itself retains unknown availability. Occupied digest-named
destinations are excluded; no overwrite or merge is proposed.

## Trusted policy and reproducibility

The [synthetic request](../../pkg/modelrouter/testdata/catalog/request.json) selects
four deliberately nonexistent `fixture/` repositories. Their labels exercise
Qwen, GLM, Kimi and DeepSeek coverage; they are not observations of real releases.
The [tests](../../pkg/modelrouter/catalog_test.go) and
[CLI tests](../../cmd/model_catalog_test.go) run the complete fixture path with
fixed observation time and synthetic capacity. Fixture approvals are manufactured
only inside this explicitly synthetic test context, bound to exact fixture digests.
The command never approves a discovered item itself.

Examples of the already-tested command shape, using an existing local test folder:

```text
zds-core model-catalog scan --request pkg/modelrouter/testdata/catalog/request.json --fixtures pkg/modelrouter/testdata/catalog
zds-core model-catalog plan --catalog /absolute/catalog.json --policy /absolute/policy.json
```

The local policy explicitly supplies repository/ref/family allowlist, quota,
observed used/free bytes, observation origin/time, free-space floor, per-item limit,
item count (1–64), concurrency (1–4), existing canonical absolute destination,
`retain_all`, and any digest-bound local reviews. A review requires
`state=approved_for_planning`, `license_permitted=true` and
`remote_code_not_required=true`. Policy and catalog JSON reject unknown fields,
duplicate/case-folded keys and trailing data. Negative/unknown capacity, integer
overflow, unsupported retention and symlink destinations fail closed.

With capacity origin `live_filesystem`, the CLI refreshes used/free bytes and time
from the selected directory before planning. Linux support is implemented; other
platforms explicitly reject live measurement. Only filesystem metadata is read,
bounded to 10,000 entries and depth 32, with no symlinks/special files. Logical
sizes can overcount sparse files/hardlinks. Concurrent changes can invalidate the
snapshot; no reservation or download-readiness claim follows. Library callers
supply a trusted current observation themselves. Fixture catalogs require synthetic
capacity; live catalogs require live capacity. Mixing them is rejected.

Limits: 2 MiB per provider response, 8 MiB aggregate input/catalog/output,
64 catalog observations, 256 manifest entries per item, 32 JSON nesting levels,
64 KiB scan request and 128 KiB CLI policy. At most eight complete repository
snapshots are discovered per scan. No broad family search, minimal-variant picker,
release-quality assessment, verified downloads, retries/resume, automatic review,
weekly job, deletion or dashboard is implemented.

Live mode requires `scan --live` with a separate request containing only explicit
real public targets. No live model metadata was fetched in Session 04: adapter
transport tests use in-memory responses, while the actual Core binary was checked
with synthetic fixtures. Current primary documentation supports the API mapping;
live provider conformance remains unverified.

See [Session 04 validation](../validation/model-catalog-2026-09-16/README.md)
for exact commands, results, artifact paths and the scheduling gate.

## Selected local verification (TASK-0041, September 23)

The additive `model-catalog verify --catalog /absolute/catalog.json --selection
/absolute/selection.json` command measures explicitly selected local files. It
never discovers a cache or chooses paths from provider metadata. The trusted
operator supplies an exact observation digest, resolved revision, existing
canonical absolute root, and a one-to-one mapping covering the entire manifest:

```json
{
  "observation_sha256": "<exact catalog observation_sha256>",
  "revision": "<exact resolved 40-character revision>",
  "root": "/absolute/disposable-fixture-root",
  "mappings": [
    {"manifest_path": "weights.bin", "local_path": "data/selected.bin"}
  ],
  "max_files": 1,
  "max_file_bytes": 1024,
  "max_total_bytes": 1024,
  "read_deadline_ms": 5000
}
```

The example mapping must be expanded to cover every entry in the selected real
input manifest; it is not a partial-manifest option. CLI selection JSON is bounded
to 128 KiB and uses the existing strict duplicate/unknown-key/depth/trailing-data
checks. Library input validates the existing catalog contracts and digest, complete
coverage, exact revision, duplicate observations and manifest/mapping collisions.
Limits are explicit: 1–256 files, positive per-file and total byte budgets, maximum
300,000 ms read duration. Reads never exceed the selected known file sizes. Unknown
sizes/checksums remain `unknown` and are not read. Over-budget selections fail before
payload reads. Missing files are reported; no files or directories are created.
Local relative names use the existing safe-path rules plus ASCII-only spelling and
maximum depth 32; case collisions and file/directory conflicts are rejected.

The separate `CatalogInventory` result binds catalog ID, exact observation digest,
revision, catalog observation time and a digest of the trusted selection. It records
measurement start/end time and per-file expected/measured sizes and digests with
statuses/reasons. LFS SHA-256 hashes payload bytes; Git blob SHA-1 hashes
`blob <size> NUL` followed by bytes. Pointer Git IDs never stand in for LFS payload
SHA-256. Fixture observations yield `origin=synthetic_fixture`, never live evidence.
No catalog record or review is mutated and the existing planner still budgets full
bytes. No storage discount, download grant, overwrite or activation is implied.

Aggregate status is `verified` only when every file matches; any mismatch yields
`mismatch`; otherwise some verified files yield `partial`, all missing yields
`missing`, and other incomplete measurements yield `unknown`. Per-file statuses
retain mixed outcomes. **Exit 0 requires all verified.** An incomplete measurement
writes its JSON report to stdout and returns nonzero with a bounded error; invalid
inputs/root failures return nonzero without a report. A verified checksum establishes
bytes only, not model safety, license permission, runtime compatibility, authenticity
of provider metadata or activation rights. Git SHA-1 retains its algorithm's known
limitations; this command does not strengthen provider-declared digests.

Filesystem support deliberately requires Linux `openat2` and trusted kernel procfs;
other platforms/unsupported kernels fail closed. `os.Root` pins the selected root;
`openat2` rejects symlinks/magic links in every component. Payload traversal also
rejects mount crossings. An `O_PATH` descriptor pins an inode before classifying it;
only regular files are reopened through our own `/proc/self/fd` descriptor, avoiding
FIFO blocking/device activation and final-component replacement during open.
Canonical root identity is checked using a separate no-symlink traversal from `/`.
Post-read and final reopens compare identity, size, mode, mtime and ctime. The final
reopen also rehashes measured bytes and compares the two readings, so a persistent
content change can be detected even when timestamps collide. Both readings share
the requested total byte budget; files that cannot be rechecked within the budget
are reported as unknown. Allow enough budget for two reads of each measured file.
Detected file/root changes downgrade measurements to unknown. Errors never include
payload contents or raw filesystem errors. Unmapped directory contents are not
enumerated.

This is **not a stable snapshot or immutable custody proof** (`stable_snapshot=false`).
Files can change after the final check; transient ancestor replacement/restoration,
hardlinks, privileged mount manipulation, a malicious filesystem and concurrent
in-place writers cannot be excluded as a general threat model. Root and filesystem
must be trusted and kept stable by the operator. Deadline/cancellation checks occur
between reads and before completion; a blocked kernel filesystem syscall is not
forcibly interrupted. There is no hard wall-clock guarantee on slow/FUSE/network
filesystems. Payload reads can update access times under filesystem policy; this
code opens no payload for writing and performs no extraction, move or deletion.

Only disposable synthetic bytes have been measured in this task. The earlier
metadata-only validation above remains historical evidence; no real archive,
live source, Windows runtime, model loading, provider call or schedule was tested.
