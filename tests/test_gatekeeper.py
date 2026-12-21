import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(__file__)), "vpn"))
from gatekeeper import AccessRequest, Gatekeeper

class GatekeeperTest(unittest.TestCase):
    def test_trusted_agent_allowed(self):
        g = Gatekeeper()
        req = AccessRequest("agent.hermes", 80.23, 8, public_key="KEY=")
        self.assertTrue(g.decide(req)["allowed"])
        self.assertIn("[Peer]", g.grant(req, "10.0.0.2/32"))
    def test_newcomer_denied(self):
        g = Gatekeeper()
        req = AccessRequest("agent.new", 50.0, 0, public_key="KEY=")
        self.assertFalse(g.decide(req)["allowed"])
    def test_frozen_denied(self):
        g = Gatekeeper()
        req = AccessRequest("agent.x", 90.0, 20, status="frozen", public_key="KEY=")
        self.assertEqual(g.decide(req)["reason"], "passport_frozen")
    def test_owner_override(self):
        g = Gatekeeper()
        req = AccessRequest("agent.jonas", 50.0, 0, public_key="KEY=",
                            is_owner=True, human_approved=True)
        self.assertTrue(g.decide(req)["allowed"])
        req2 = AccessRequest("agent.jonas", 50.0, 0, public_key="KEY=", is_owner=True)
        self.assertFalse(g.decide(req2)["allowed"])
    def test_revoke_on_score_drop(self):
        g = Gatekeeper()
        req = AccessRequest("agent.hermes", 80.23, 8, public_key="KEY=")
        g.grant(req, "10.0.0.2/32")
        self.assertEqual(g.revoke_below({"agent.hermes": 40.0}), ["agent.hermes"])
        self.assertNotIn("agent.hermes", g.sessions)

if __name__ == "__main__":
    unittest.main()
