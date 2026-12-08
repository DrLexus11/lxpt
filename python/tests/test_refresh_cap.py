"""Per-spurt cap on refreshes (v1.7, choice 35, draft): a slow carrier cannot pay a
CLAIM+TALKING pair on every unchanged SUB of every listener for a whole spurt."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import gen_core_fixtures as g  # noqa: E402
from lxpt import relay as rl  # noqa: E402


def run(cap):
    r = rl.Relay(g.h("this relay", 16), rl.Limits(channels=32, legs=8, peers=4, spurts=4, dedup=128, talkers=64), 30,
                 rl.RelaySettings(sub_refresh_spurt_max=cap))
    subs = [(0, g.C(0, g.m_sub([("ayse", "ops", "voice")]))), (0, g.C(1, g.m_sub([("deniz", "ops", "voice")])))]
    for at, e in subs + g.claim_steps(10, 0, g.m_claim("ayse", 1)) + [(10, g.T()), (60, g.C(0, g.m_frame("ayse", 1, 0)))]:
        g.relay_step(r, at, e)
    sends = []
    for at in (100, 400, 700, 1000):
        out = g.relay_step(r, at, g.C(1, g.m_sub([("deniz", "ops", "voice")])))
        sends.append(sum(1 for line in out if line.startswith("send c1")))
    for at, e in [(1100, g.C(0, g.m_release("ayse", 1)))] + g.claim_steps(3000, 0, g.m_claim("ayse", 2)) + \
            [(3000, g.T()), (3050, g.C(0, g.m_frame("ayse", 2, 0)))]:
        g.relay_step(r, at, e)
    out = g.relay_step(r, 3100, g.C(1, g.m_sub([("deniz", "ops", "voice")])))
    return sends, sum(1 for line in out if line.startswith("send c1")), r.sub_refreshes, r.sub_refreshes_capped


class RefreshCap(unittest.TestCase):
    def test_default_is_v070(self):
        self.assertEqual(run(0), ([2, 2, 2, 2], 2, 5, 0))

    def test_cap_one_per_spurt(self):
        self.assertEqual(run(1), ([2, 0, 0, 0], 2, 2, 3))

    def test_cap_two(self):
        self.assertEqual(run(2), ([2, 2, 0, 0], 2, 3, 2))

    def test_range(self):
        with self.assertRaises(rl.SettingsError):
            rl.RelaySettings(sub_refresh_spurt_max=256)


if __name__ == "__main__":
    unittest.main()
