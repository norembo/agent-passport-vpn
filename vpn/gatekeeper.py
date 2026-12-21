"""Trust-gated VPN access decisions + WireGuard peer config generation.
No tunnel is opened here; this is the control plane a WireGuard server
consults before adding a peer."""
from dataclasses import dataclass, field

@dataclass
class AccessRequest:
    agent_id: str
    trust_score: float
    verified_tasks: int
    status: str = "active"  # active | pending | frozen | revoked
    is_owner: bool = False
    human_approved: bool = False
    public_key: str = ""

@dataclass
class Gatekeeper:
    min_trust_score: float = 55.0
    min_verified_tasks: int = 1
    sessions: dict = field(default_factory=dict)

    def decide(self, req: AccessRequest) -> dict:
        if req.status == "revoked":
            return {"allowed": False, "reason": "passport_revoked"}
        if req.is_owner and req.human_approved and req.public_key:
            return {"allowed": True, "reason": "owner_human_approved"}
        if req.status != "active":
            return {"allowed": False, "reason": f"passport_{req.status}"}
        if req.trust_score < self.min_trust_score:
            return {"allowed": False, "reason": "trust_below_threshold"}
        if req.verified_tasks < self.min_verified_tasks:
            return {"allowed": False, "reason": "no_verified_work"}
        if not req.public_key:
            return {"allowed": False, "reason": "missing_wireguard_key"}
        return {"allowed": True, "reason": "trust_ok"}

    def grant(self, req: AccessRequest, allowed_ips: str) -> str:
        decision = self.decide(req)
        if not decision["allowed"]:
            raise ValueError(decision["reason"])
        self.sessions[req.agent_id] = {"allowed_ips": allowed_ips, "score": req.trust_score}
        return (f"[Peer]\n# {req.agent_id} trust={req.trust_score}\n"
                f"PublicKey = {req.public_key}\nAllowedIPs = {allowed_ips}\n")

    def revoke_below(self, scores: dict) -> list:
        revoked = [a for a, s in scores.items()
                   if a in self.sessions and s < self.min_trust_score]
        for a in revoked:
            del self.sessions[a]
        return revoked
