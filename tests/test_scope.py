import unittest

from offensive_agent.models import Action
from offensive_agent.scope import ScopeGuard, ScopeViolation


class ScopeGuardTest(unittest.TestCase):
    def setUp(self) -> None:
        self.guard = ScopeGuard(("192.0.2.0/24", "shop.lab"))

    def test_allows_subnet_ip_url_and_exact_hostname(self) -> None:
        for target in (
            "192.0.2.15",
            "192.0.2.0/28",
            "192.0.2.15:8080",
            "https://192.0.2.15/orders",
            "shop.lab:443",
        ):
            with self.subTest(target=target):
                self.guard.validate(target)

    def test_blocks_supernet_outside_ip_and_hostname_suffix(self) -> None:
        for target in ("192.0.0.0/16", "198.51.100.1", "evil.shop.lab"):
            with self.subTest(target=target):
                with self.assertRaises(ScopeViolation):
                    self.guard.validate(target)

    def test_validates_action_target(self) -> None:
        self.guard.validate_action(Action("fingerprint_http", "192.0.2.15:8080"))


if __name__ == "__main__":
    unittest.main()
