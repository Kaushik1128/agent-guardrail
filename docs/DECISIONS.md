# Design decisions

Newest last. Each entry gives the choice and what it costs.

### 1. Serve only MCP 2026-07-28
The SDK also accepts older, session-based versions and has no off switch, so an ASGI guard rejects them
first. This removes session state and a second code path to secure. Cost: older clients cannot connect.

### 2. Low-level SDK server, not the decorator API
The gateway mirrors tools it learns about at run time, so it needs exact control of schemas and results.
Cost: argument validation is not automatic and the gateway must do it.

### 3. Tools are exposed as `<upstream>.<tool>`
Two servers can offer the same tool name, and a policy must name exactly one. Cost: agents see longer
names than the tool server uses.

### 4. The gateway holds its own tool server credentials
Agent keys are never forwarded, and tool servers accept only the gateway's key. Compose also puts agents
and tool servers on separate networks. Cost: a tool server cannot tell which agent is calling.

### 5. Static bearer keys instead of OAuth
Keys come from the environment, and startup fails if one is short, missing or shared. This keeps the
project runnable offline. Cost: no rotation, expiry or delegation, so it is not production identity.

### 6. Tool servers may not prompt the user
An `InputRequiredResult` from upstream is refused rather than relayed, because an untrusted server could
use it to phish for data. Cost: tools that need elicitation do not work through the gateway.

### 7. Scripted demo agent
The demo replays fixed steps, including the ones a hijacked agent would take, so results are repeatable
and do not depend on a model refusing. Cost: it does not show a live model being hijacked.

### 8. Policies state what is permitted, never what is forbidden
There are no deny rules and no rule ordering. A check that cannot be evaluated counts as failed, so a
missing or mistyped argument is denied or held. Cost: policies are longer than a blocklist would be.

### 9. Format-aware checks for email, paths and SQL
Regular expressions on SQL or paths are easy to bypass, so SQL is parsed and only permitted syntax
passes. A blocklist version let `WHERE id IN customers` through. Cost: some harmless SQL is refused, such
as CTEs, and safety assumes the parser and the database read a query the same way.

### 10. GCRA rate limits in PostgreSQL
One timestamp per key and one atomic statement give exact limits across gateway instances, with no window
edge to exploit. Denied calls count towards the agent's limit. Cost: a database write per call.

### 11. Tool definitions are pinned in a reviewed lock file
The lock stores full definitions, so changes show up in a diff. A new or changed tool is hidden and
refused. Cost: legitimate updates need `guardrail pin-tools` and a review, and a change can go unnoticed
for up to 30 seconds while the catalogue is cached.

### 12. Suspicious tool results are flagged, not blocked
Phrase matching misses attacks and misfires on harmless text, so it only adds a warning. Protection comes
from the policy on the next call. Cost: a model still sees the hostile text.

### 13. Separate database owner and gateway login
Migrations run once with the owner's credentials. The gateway's login can only do what each migration
grants. Cost: two sets of credentials to manage.
