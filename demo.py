import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "vpn"))
from gatekeeper import AccessRequest, Gatekeeper

# Real ledger scores 2026-12-21
AGENTS = [("agent.hermes",80.23,8),("agent.chatgpt",64.21,3),("agent.muse",59.44,3),
          ("agent.gemini",56.51,2),("agent.jonas",50.0,0)]
g = Gatekeeper()
for i,(agent,score,verified) in enumerate(AGENTS):
    req = AccessRequest(agent, score, verified, public_key=f"DEMOKEY{i}=", is_owner=(agent=="agent.jonas"), human_approved=(agent=="agent.jonas"))
    d = g.decide(req)
    print(agent, score, "->", d)
    if d["allowed"]:
        print(g.grant(req, f"10.0.0.{i+2}/32"))
