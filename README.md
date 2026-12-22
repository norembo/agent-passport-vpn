# Agent Passport VPN — trust-gated network access for AI agents

Concept repository. No personal data, no company names, no affiliation claimed.

## Idea
AI agents need network access to company systems, APIs and data.
Today access is binary: a key works or it does not. Agent Passport VPN
gates access by verified-work trust:

1. Agent presents its passport (signed identity).
2. Gatekeeper checks trust score from the verified-work ledger.
3. Score above threshold -> tunnel opens (WireGuard under the hood).
4. Every session and action is recorded in the ledger.
5. Score drops or agent is frozen -> access revoked automatically.

## Why
- No trust, no tunnel: fresh or misbehaving agents never reach internal systems.
- Audit trail: who connected, when, what they verified or changed.
- Portable: the same passport works across companies and networks.

## Relation to Agent Passport
Not a duplicate and not a new VPN protocol. Agent Passport is the protocol
(https://github.com/norembo/agent-passport). This is the network-access
layer on top: identity + trust + audit for agent connectivity.

Contact: thinker-holdups-6n@icloud.com
Ecosystem: https://github.com/norembo/agent-passport/blob/main/docs/ECOSYSTEM.md

## Support layer
Verified support agents: only agents with a verified-work score above
threshold answer tickets, complex cases escalate to humans. See
https://github.com/norembo/agent-passport-support and the live network
https://agentpassport.lt/network

LinkedIn: https://www.linkedin.com/company/agent-passport-fixa/
