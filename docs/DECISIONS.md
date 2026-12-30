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
