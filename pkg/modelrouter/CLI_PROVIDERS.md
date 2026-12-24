# Signed-in Claude and Codex providers

Core's repair command can call an installed, signed-in CLI through its existing
modelrouter and inference ledger. These opt-in providers are `claude-cli` and
`codex-cli`. There is no API-token extraction, proxy service, new database or
automatic provider fallback. API-key providers remain available separately.

Both adapters require PUBLIC classification, a trusted provider allowlist, an
absolute executable path, a specific model, one system/user message pair and a
bounded closed JSON schema. They reject tools and unsupported generation options.
Only Linux execution is implemented; other platforms return an explicit error.
Existing Windows builds remain supported.

A trusted model configuration selects the installed executable through
`providers.<name>.cli_executable`, the model through `default_model`, and explicitly
allows that provider in `classification_policy.PUBLIC`. The ordinary repair
`--live --provider --model-config` requirements still apply. Default configuration
does not enable either new provider. Installing/authenticating CLIs is outside
normal task execution; the adapter uses the login already managed by that CLI.

## Process boundaries

Each invocation uses a fresh private temporary directory. The system instruction
and schema are bounded local inputs; source/failure context goes over stdin.
No candidate repository, expected-answer suite or repair database enters the
CLI working directory. The CLI's own authenticated network connection is separate
from Core's offline candidate containers.

Both processes have a 90-second outer deadline, 512 KiB stdout ceiling and 16 KiB
discarded diagnostic ceiling. Pause/deadline cancellation terminates the process
group. Stderr and raw provider errors never enter inference logs. Temporary files
are removed after the call. There is no detached worker or automatic resumption.

Claude uses the official print-mode structured result with safe mode, no tools,
no MCP, disabled hooks/customizations, no session persistence, two turns and a
$2 per-invocation CLI budget. The model output token limit is supplied to Claude;
aggregate output counters exceeding the caller's cap are also rejected. The
adapter requires a successful result, structured output and complete usage.

Codex uses official ephemeral exec mode, ignores user configuration and exec rules,
disables hooks/plugins/apps/host skill discovery and model-facing execution, browser,
image and delegation features, and uses read-only sandboxing with no approval
prompts. It replaces the system instruction and disables project instruction
collection and web search. Authentication remains with Codex, including keyring
access. The adapter accepts only reasoning and message events from a single turn;
tool events, errors, a missing `turn.completed`, invalid usage or data after the
terminal event cause rejection. The one exact pre-turn notice reporting that
Code Mode is disabled is accepted, since it confirms an intentional restriction;
that notice during a turn and every other error remain failures. A message by itself is never evidence of success.
Codex has a wall-time/output-byte bound; its token count is checked after the turn,
not a claimed server-side hard token or dollar cap.

These CLI controls are not a replacement for the candidate execution sandbox.
The trusted CLI runtime retains the host access needed for authentication.
Admin-managed CLI policy remains authoritative. Synthetic PUBLIC trials do not
establish compliance for confidential inputs; these adapters reject that scope.

## Accounting and verification

The existing ledger records attempt start before dispatch, then completion and
available usage. Claude counters aggregate its CLI invocation, including any
helper models; its configured model labels the requested session rather than a
single API call. No single-model price card is supplied in the live test. Codex
usage comes from the completed turn, including cached/reasoning counters when
reported. Missing detail stays unknown; no subscription bill is inferred.

Proposal generation records `executed`. Core's independent verifier establishes
acceptance and leaves the candidate `awaiting_review`; the CLI never decides
whether its own code passed. Repair state contains the complete candidate and
checker results. Nothing automatically edits the original project or pushes Git.

Official interface references checked September 9, 2026:
[Claude programmatic mode](https://code.claude.com/docs/en/headless),
[Claude CLI reference](https://code.claude.com/docs/en/cli-reference),
[Codex noninteractive mode](https://learn.chatgpt.com/docs/non-interactive-mode),
[Codex configuration](https://learn.chatgpt.com/docs/config-file/config-reference).
Installed CLI help was checked as well. Unsupported flags on an older installed
CLI cause an explicit invocation failure, not a silent removal of controls.
