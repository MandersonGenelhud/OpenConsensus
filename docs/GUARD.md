# Guessing and stolen tokens (`oc_guard.py`)

Used by the secure broker and by the FrameChain studio endpoint. Both listen on Unix
sockets only, so the kernel reports the calling account (uid) and process (pid)
(`SO_PEERCRED`). A caller cannot forge this, unlike anything in the request.

## Guessing (brute force)

| Rule | Default |
|---|---|
| Unknown or malformed tokens from one account before it is blocked | 10 within 5 min |
| First block, then each repeat doubles | 60 s, up to 24 h |
| While blocked, even a **correct** token is refused | always |
| Failures from all accounts together that start a lockdown | 1000 per hour |
| Lockdown: only accounts that worked before the attack may continue | 30 min |

Revoked or expired tokens are refused but do not count as guessing. This way a forgotten
worker cannot lock out the other agents of its account. A blocked account receives 429
with the seconds to wait. Tokens are 256-bit random values: guessing them is not feasible.
These rules exist to stop the noise early and to raise an alert.

## Copied tokens

The first account that uses a token owns it (trust on first use). In FrameChain, the owner
can also be set at registration with `register-agent --bind-uid`. If the same token arrives
from another account:

1. that request is refused;
2. the token is marked **compromised** and refused for everyone, the owner included;
3. an alert is recorded (account and pid of the caller, account of the owner).

Recovery: issue a new token. Broker: `security-admin.py issue <room> <agent>`.
FrameChain: `python -m framechain register-agent ...` again. The old token stays dead.

FrameChain tokens also expire (90 days by default, `--ttl-days`).

## Where the alerts are

* Broker: `audit.log`, events `"event":"security"` with `alert` = `source_blocked`,
  `lockdown` or `token_misuse`. Pins are kept in `/state/token-pins.json` (0600, token
  hashes only, never in the audit log).
* FrameChain: `python -m framechain security` lists every agent (status, owner account,
  last account and pid, uses, days until expiry) and the security events.
  `revoke-agent <id> <reason>` stops one token. `revoke-all <reason>` is the emergency stop.

## Limits (be aware)

* An attacker who runs **as the same account** as an agent can read that agent's token
  file. Account separation is the protection here: one system account per agent, and token
  files with mode 0600.
* Provider API keys (OpenAI, Gemini, Bedrock) are not handled by this code. They live in
  the network layer and are injected into requests, so the code never sees them. Set usage
  limits and alerts in each provider's dashboard as well.
