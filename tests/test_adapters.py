from pathlib import Path
import unittest

from offensive_agent.adapters.httpx import HttpxAdapter
from offensive_agent.adapters.nmap import NmapAdapter
from offensive_agent.models import Action


FIXTURES = Path(__file__).parent / "fixtures"


class NmapAdapterTest(unittest.TestCase):
    def test_builds_bounded_command(self) -> None:
        command = NmapAdapter().build_command(
            Action("discover_network", "192.0.2.0/24", {"timing": "T3", "top_ports": 100})
        )
        self.assertEqual(command[-1], "192.0.2.0/24")
        self.assertIn("-oX", command)
        self.assertIn("100", command)

    def test_parses_hosts_and_only_open_services(self) -> None:
        events = NmapAdapter().parse(
            mission_id="mission_test",
            evidence_id="evidence_test",
            stdout=(FIXTURES / "nmap_sample.xml").read_bytes(),
            stderr=b"",
        )
        self.assertEqual([event.asset_type for event in events], ["host", "service", "service"])
        self.assertEqual(events[0].asset_key, "host:192.0.2.15")
        self.assertEqual(events[2].facts["port"], 8080)
        self.assertEqual(events[2].relations[0].source_key, "host:192.0.2.15")


class HttpxAdapterTest(unittest.TestCase):
    def test_parses_endpoint_and_relations(self) -> None:
        events = HttpxAdapter().parse(
            mission_id="mission_test",
            evidence_id="evidence_test",
            stdout=(FIXTURES / "httpx_sample.jsonl").read_bytes(),
            stderr=b"",
        )
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].asset_key, "endpoint:http://192.0.2.15:8080")
        self.assertEqual(events[0].facts["status_code"], 200)
        self.assertEqual(events[0].relations[1].source_key, "service:tcp:192.0.2.15:8080")


if __name__ == "__main__":
    unittest.main()
