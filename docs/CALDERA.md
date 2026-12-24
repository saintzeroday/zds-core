# CALDERA in ZDS Core

The **CALDERA** navigation item opens a separate page at `/caldera`. It connects
to the ZDS CALDERA installation on the machine running Core. The page embeds the
MITRE CALDERA interface in a read-only frame and shows local server status and
ability inventory. It does not use Red Team records or its enablement.

The page can start the local server, run the fixed disposable Linux research
exercise after the operator selects the approval checkbox, and stop the lab.
The browser must be signed in, connect directly from the Core machine over a
loopback address, and submit a same-origin request with a valid session CSRF
token. The local CALDERA policy is still evaluated for every exercise. Core
invokes only a locally installed executable matching its pinned checksum; the
page cannot choose executable paths, commands, targets, or abilities. The page
can initialize the research policy after explicit approval, without replacing an
existing policy. Successful lab results are displayed only to the browser session
that started the run, after local evidence integrity verification.

The local CALDERA service exposes only reviewed read-only routes from the
upstream interface. Its operation, configuration, agent, payload and scheduling
mutation routes are blocked. This preview does not support arbitrary CALDERA
operations or additional targets. The interface and inventory belong to the
local host installation and are shared across Core tenants, rather than being
imported into tenant records. Only connect an instance whose inventory may be
viewed by Core dashboard users.

Core accesses the local overview at `127.0.0.1:8888`. It uses a fixed loopback
address, does not use configured HTTP proxies or follow redirects, and does not
forward Core credentials. The installation needs its prepared local container
runtime and images. The embedded interface requires a browser on the same
machine and may be blocked when Core is served over HTTPS due to mixed-content
rules. Directly browsing `http://127.0.0.1:8888/` opens the same read-only
upstream interface locally.
