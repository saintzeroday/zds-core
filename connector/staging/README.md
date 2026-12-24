# Staged local imports

The existing connector registry exposes `staging-nmap` (`xml`) and
`staging-network-assurance` (`json`). Each factory requires exactly one trusted
configuration member, `host_ip`, containing a canonical numeric IP address.
These are pure import adapters; they perform no discovery, scanner execution,
file reads, network access or persistence.

The staging host supplies authenticated tenant/environment scope, shared privacy
enforcement before parsing, authorization, health/failure accounting, asset
binding, input/evidence hashes and Proof/Assessment custody. Calling a pure parser
does not bypass those runtime effects or grant authority to perform them.

Nmap imports reuse `scanner.ParseServiceXML` after bounded validation. The accepted
subset is service-discovery XML with one exact pinned IP address per host, up/down
status, TCP/UDP ports and standard service attributes. DTDs, script output,
namespaces, duplicate attributes and ambiguous singleton elements are rejected.
All host addresses, including down hosts, must match the pin. Normalized results
include only open ports, with informational severity: an open port is not by
itself a demonstrated vulnerability. Exports containing Nmap's optional DOCTYPE
must be produced without that declaration for this staged subset.

Network Assurance imports reuse its existing strict versioned report parser and
Finding conversion. Only failed configuration checks become findings; unassessed
checks are not converted to passes or failures. Report customer/asset labels do
not select a tenant, asset or destination. Report origin is untrusted until
separately established; input hashes prove bytes, not authorship.

Both adapters limit input to 1 MiB and output to 256 findings. Nmap additionally
limits hosts to 128, ports to 256, XML tokens to 32,768 and depth to 16. IDs are
deterministic, sorted and duplicate-rejecting. Raw input is not retained in the
normalized `RawOutput` field. Errors use fixed invalid/scope/limit/format
categories and never echo imported content. Privacy still must process input and
normalized evidence before persistence; the adapters do not invent a second
privacy policy or connector framework.
