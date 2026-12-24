# Offline raw-message metadata intake

`email.ParseRawMessage(raw []byte, host email.IntakeContext)` is a pure, bounded
adapter for explicitly supplied bytes. The host supplies a positive tenant ID,
nonempty reporter and collection time; the adapter never derives them from mail
headers. The host remains responsible for authenticating the caller and scoping
that context. No mailbox, API route, workflow, storage or provider is connected.

The result contains the existing `email.PhishingReport` and
`forensic.EvidenceItem`, plus bounded attachment metadata and explicit coverage.
`Verdict` is `unknown`, severity is empty, authentication is `unverified`, and
coverage is always `metadata_only_unreviewed`. Success establishes metadata
parsing for the supported subset, not message safety, malware review or complete
semantic interpretation of email. DNS posture parsers/scoring are unchanged.
SPF, DKIM, DMARC and Authentication-Results header claims are not verified.

`chain.Hash` computes SHA-256 over **all original bytes**, including header
formatting, preambles and epilogues. `Evidence.FileSize` is that original byte
count. The adapter neither changes nor retains the raw slice; callers must not
mutate it during a call. The item is an `artifact` with no filename, storage path,
record ID or invented creation time. There is no stored file, custody event,
signature, ledger append, receipt or claim of independent collection. The hash
commits bytes, not their authenticity, origin or host-supplied provenance.
`forensic.VerifyEvidence` requires a real stored file and is not applicable to
this unstored item. Future authorized persistence must use existing boundaries.

From, recipients and subject are parsed/decoded metadata. Exactly one nonempty
From mailbox is required. Empty/duplicate From, multiple From mailboxes,
malformed address fields and duplicate singleton headers (even identical ones)
fail. Repeated Received, Authentication-Results, DKIM-Signature and X-* fields
remain opaque claims. Resent-* identities are unsupported and fail. Header Date
and Message-ID are retained as raw metadata, not authoritative time or IDs.

`ExtractSenderIP` now considers only actual Received fields, accepts standard
IPv4/IPv6 syntax using `net.ParseIP`, and bounds input to 32 KiB. It returns the
first syntactically valid bracketed claim in supplied field order, including
folded fields and optional IPv6: prefixes. It does not determine SMTP trust
boundaries or origin. The adapter exposes it only as
`UntrustedReceivedIPClaim`; `Report.SenderIP` stays empty to avoid presenting a
hop claim as sender identity. Invalid or oversized helper input returns empty,
which is not a promise that no hop exists.

## Supported subset and ceilings

| Bound | Ceiling per call |
| --- | --- |
| Raw supplied message | 1 MiB |
| Wire header block, including folding and terminator | 32 KiB per root/part |
| Normalized MIME header block | 32 KiB per root/part |
| Header field occurrences | 200 per root/part |
| MIME nodes, including root and containers | 64 |
| MIME nesting | root depth 0, maximum depth 4 |
| Decoded bytes | 256 KiB per leaf; 512 KiB across leaves |
| Attachments/opaque leaves | 32 |
| Decoded subject/address header or filename, MIME parameter, reporter | 1,024 bytes each |
| Mailboxes | 32 per recipient field; one From/Sender |

The caller must bound acquisition before allocating `raw`. These limits bound
parser work and payload allocation; they are not an absolute process RSS/CPU
quota. Only the current call owns its state. Errors return a nil result and
fixed text rather than echoing sensitive parser input or a partial report.

Parsing uses standard `net/mail`, MIME, multipart and encoding parsers with
additional strict preflight checks. CRLF and LF header termination are accepted;
an explicit blank header/body separator is required. Original headers are kept
verbatim; normalized fields are additional untrusted projections.

Supported transfer encodings: default/7bit, 8bit, binary, strict base64 and
quoted-printable. Invalid base64, missing padding/truncation, invalid quoted-
printable escapes, non-ASCII default/7bit content and malformed MIME fail.
Text charsets and encoded-word metadata support UTF-8 and US-ASCII only, with
byte validation; unsupported declarations fail. Text defaults to US-ASCII.
Binary content is opaque metadata: no archives are decompressed and no files
are analyzed. MIME decoding is not archive decompression.

Multipart mixed, alternative and related are traversed within the ceilings.
Preambles and epilogues contribute to raw hash/size but are not decoded or
reported as content. Multipart transfer encodings other than default/7bit/8bit,
unsupported multipart subtypes (including signed/encrypted/digest), nested
message/* entities, empty/truncated multipart and multipart attachments fail.
The standard writer's `SetBoundary` validator is used on a zero-value writer
only; no writer, random boundary, output or filesystem operation is started.

Only ordinary MIME parameters are supported. Duplicate parameters, conflicting
name/filename values and RFC2231 extended/continued parameter names fail rather
than silently selecting a fallback. Encoded-word filenames are supported under
the same charset rules. This intentionally rejects some valid email formats;
expanding coverage needs another bounded change and tests.

Attachment filenames are **untrusted strings, never paths**. Duplicate names,
absolute paths and traversal names are retained in wire order with MIME-node
ordinal, declared media type and decoded byte count. No attachment bytes are
returned, written, opened or executed. Anonymous attachment names remain empty;
no filename or safety verdict is invented. Non-text leaf parts are counted as
opaque attachments even without a filename. Text attachments require an explicit
attachment disposition or filename. URLs/body text are not extracted or visited;
URLs may still appear as untrusted strings in the preserved headers.

## Private handling and validation

`PhishingReport.Headers`, addresses, subject, filenames and reporter can contain
sensitive text. Keep raw bytes and results local/private, tenant-scoped and out
of ordinary logs. Apply the existing shared privacy/egress policy before any
external/model forwarding. This parser does **not** redact secrets and does not
guarantee privacy by virtue of being local. Escape metadata at any future UI;
do not render headers, HTML bodies or filenames as trusted markup/instructions.

Synthetic tests cover ordinary/encoded messages, forged authentication/context,
ambiguous headers, MIME metadata, traversal/duplicate names, malformed/unsupported
encodings/charsets, exact/exceeded ceilings, raw-byte hashing, mixed tenants and
a source dependency check for side-effect APIs. No live email, network/DNS/auth
verification, URL fetching, file detonation, provider call or production mailbox
integration has been tested or implemented.
