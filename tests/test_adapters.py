import json
from pathlib import Path
import unittest

from offensive_agent.adapters.dns import ReverseDnsAdapter
from offensive_agent.adapters.ffuf import FfufAdapter
from offensive_agent.adapters.httpx import HttpxAdapter
from offensive_agent.adapters.ip_neighbor import IpNeighborAdapter
from offensive_agent.adapters.ip_route import IpRouteAdapter
from offensive_agent.adapters.katana import KatanaAdapter
from offensive_agent.adapters.nmap import (
    NmapAdapter,
    NmapHostScanAdapter,
    NmapServiceAdapter,
)
from offensive_agent.adapters.nuclei import NucleiAdapter
from offensive_agent.adapters.playwright import PlaywrightAdapter
from offensive_agent.adapters.tls import TlsCertificateAdapter
from offensive_agent.adapters.base import ToolExecutionContext
from offensive_agent.models import Action


FIXTURES = Path(__file__).parent / "fixtures"


class IpRouteAdapterTest(unittest.TestCase):
    def test_parses_default_and_routed_networks(self) -> None:
        events = IpRouteAdapter().parse(
            mission_id="mission_test",
            evidence_id="evidence_test",
            stdout=(FIXTURES / "ip_route_sample.json").read_bytes(),
            stderr=b"",
        )
        self.assertEqual([event.asset_type for event in events], ["route", "network"])
        self.assertEqual(events[1].asset_key, "network:192.0.2.0/24")
        self.assertEqual(events[1].facts["origin"], "local_route_table")


class IpNeighborAdapterTest(unittest.TestCase):
    def test_parses_reachable_ipv4_neighbors_into_neighbor_and_host(self) -> None:
        events = IpNeighborAdapter().parse(
            mission_id="mission_test",
            evidence_id="evidence_test",
            stdout=(FIXTURES / "ip_neighbor_sample.json").read_bytes(),
            stderr=b"",
        )
        self.assertEqual([event.asset_type for event in events], ["neighbor", "host"])
        self.assertEqual(events[0].asset_key, "neighbor:192.0.2.1@eth0")
        self.assertEqual(events[1].asset_key, "host:192.0.2.1")
        self.assertEqual(events[1].relations[0].target_key, events[0].asset_key)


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

    def test_breadth_scan_does_not_promote_host_without_open_port(self) -> None:
        output = b"""<?xml version='1.0'?>
        <nmaprun><host><status state='up'/><address addr='192.0.2.20'
        addrtype='ipv4'/><ports><extraports state='closed' count='100'/></ports>
        </host></nmaprun>"""
        events = NmapAdapter().parse(
            mission_id="mission_test",
            evidence_id="evidence_test",
            stdout=output,
            stderr=b"",
        )
        self.assertEqual(events, [])

    def test_builds_full_host_scan_and_single_service_fingerprint(self) -> None:
        host_command = NmapHostScanAdapter().build_command(
            Action("scan_host_ports", "192.0.2.15", {"timing": "T3"})
        )
        self.assertIn("-p-", host_command)
        self.assertIn("240s", host_command)
        service_command = NmapServiceAdapter().build_command(
            Action(
                "fingerprint_service",
                "192.0.2.15:8443",
                {"timing": "T3", "version_intensity": 7},
            )
        )
        self.assertIn("-sV", service_command)
        self.assertEqual(service_command[service_command.index("-p") + 1], "8443")
        self.assertEqual(service_command[-1], "192.0.2.15")


class ReverseDnsAdapterTest(unittest.TestCase):
    def test_parses_ptr_names_without_promoting_them_to_targets(self) -> None:
        adapter = ReverseDnsAdapter()
        command = adapter.build_command(
            Action(
                "resolve_reverse_dns",
                "192.0.2.15",
                {"timeout_seconds": 5},
            )
        )
        self.assertIn("offensive_agent.dns_worker", command)
        events = adapter.parse(
            mission_id="mission_test",
            evidence_id="evidence_test",
            stdout=(FIXTURES / "dns_sample.json").read_bytes(),
            stderr=b"",
        )
        self.assertEqual(len(events), 2)
        self.assertEqual({event.asset_type for event in events}, {"hostname"})
        self.assertEqual(events[0].relations[0].source_key, "host:192.0.2.15")
        self.assertEqual(len(adapter.provenance()["worker_sha256"]), 64)


class TlsCertificateAdapterTest(unittest.TestCase):
    def test_parses_certificate_and_san_assets(self) -> None:
        adapter = TlsCertificateAdapter()
        command = adapter.build_command(
            Action(
                "inspect_tls",
                "192.0.2.15:443",
                {"server_name": "192.0.2.15", "timeout_seconds": 10},
            )
        )
        self.assertIn("offensive_agent.tls_worker", command)
        events = adapter.parse(
            mission_id="mission_test",
            evidence_id="evidence_test",
            stdout=(FIXTURES / "tls_sample.json").read_bytes(),
            stderr=b"",
        )
        self.assertEqual(events[0].asset_type, "certificate")
        self.assertEqual(events[0].facts["protocol"], "TLSv1.3")
        self.assertEqual(events[0].relations[0].source_key, "service:tcp:192.0.2.15:443")
        self.assertEqual(
            [event.asset_type for event in events[1:]],
            ["hostname", "hostname", "hostname_pattern"],
        )
        provenance = adapter.provenance()
        self.assertEqual(len(provenance["worker_sha256"]), 64)
        self.assertEqual(len(provenance["python_sha256"]), 64)
        self.assertTrue(str(provenance["version"]).startswith("OpenSSL"))

    def test_non_tls_candidate_is_recorded_as_negative_service_observation(self) -> None:
        events = TlsCertificateAdapter().parse(
            mission_id="mission_test",
            evidence_id="evidence_test",
            stdout=(FIXTURES / "tls_negative_sample.json").read_bytes(),
            stderr=b"",
        )
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].asset_type, "service")
        self.assertFalse(events[0].facts["tls_detected"])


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


class KatanaAdapterTest(unittest.TestCase):
    def test_builds_same_host_bounded_crawl_and_parses_endpoints(self) -> None:
        adapter = KatanaAdapter()
        command = adapter.build_command(
            Action(
                "crawl_http",
                "http://192.0.2.15:8080",
                {"depth": 2, "rate": 10, "max_pages": 50},
            )
        )
        self.assertIn("fqdn", command)
        self.assertIn("-max-domain-pages", command)
        self.assertIn("-omit-body", command)
        events = adapter.parse(
            mission_id="mission_test",
            evidence_id="evidence_test",
            stdout=(FIXTURES / "katana_sample.jsonl").read_bytes(),
            stderr=b"",
        )
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0].asset_key, "endpoint:http://192.0.2.15:8080/login")
        self.assertEqual(events[1].facts["status_code"], 401)
        self.assertEqual(events[1].facts["origin"], "crawl")


class FfufAdapterTest(unittest.TestCase):
    def test_builds_bounded_fuzz_and_parses_matches(self) -> None:
        adapter = FfufAdapter()
        command = adapter.build_command(
            Action(
                "enumerate_http_content",
                "http://192.0.2.15:8080/shop",
                {"rate": 10, "timeout": 5},
            )
        )
        self.assertIn("http://192.0.2.15:8080/shop/FUZZ", command)
        self.assertIn("-noninteractive", command)
        events = adapter.parse(
            mission_id="mission_test",
            evidence_id="evidence_test",
            stdout=(FIXTURES / "ffuf_sample.jsonl").read_bytes(),
            stderr=b"",
        )
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].facts["status_code"], 200)
        self.assertEqual(events[0].facts["origin"], "content_discovery")


class NucleiAdapterTest(unittest.TestCase):
    def test_builds_non_intrusive_scan_and_marks_match_unverified(self) -> None:
        adapter = NucleiAdapter()
        command = adapter.build_command(
            Action(
                "scan_http_templates",
                "http://192.0.2.15:8080",
                {"rate": 10, "severity": "low,medium,high"},
            )
        )
        self.assertIn("-no-interactsh", command)
        self.assertIn("-disable-redirects", command)
        self.assertIn("intrusive,dos,fuzz,headless", command)
        events = adapter.parse(
            mission_id="mission_test",
            evidence_id="evidence_test",
            stdout=(FIXTURES / "nuclei_sample.jsonl").read_bytes(),
            stderr=b"",
        )
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].asset_type, "finding")
        self.assertEqual(events[0].facts["severity"], "low")
        self.assertEqual(
            events[0].facts["verification"], "unverified_scanner_match"
        )


class PlaywrightAdapterTest(unittest.TestCase):
    def test_builds_mission_scoped_command_and_parses_rendered_surface(self) -> None:
        adapter = PlaywrightAdapter(session_root="/tmp/aired-browser-test")
        action = Action(
            "browse_http",
            "http://192.0.2.15:8080/",
            {"session": "anonymous", "timeout_seconds": 10, "settle_ms": 500},
        )
        command = adapter.build_execution_command(
            action,
            ToolExecutionContext(
                mission_id=f"mission_{'a' * 32}",
                job_id="job_test",
            ),
        )
        state_path = command[command.index("--state-file") + 1]
        self.assertIn(f"mission_{'a' * 32}", state_path)
        self.assertTrue(state_path.endswith("anonymous.json"))

        events = adapter.parse(
            mission_id="mission_test",
            evidence_id="evidence_test",
            stdout=(FIXTURES / "playwright_sample.json").read_bytes(),
            stderr=b"",
        )
        types = [event.asset_type for event in events]
        self.assertEqual(types.count("browser_session"), 1)
        self.assertEqual(types.count("form"), 1)
        endpoint_keys = {
            event.asset_key for event in events if event.asset_type == "endpoint"
        }
        self.assertIn("endpoint:http://192.0.2.15:8080/api/products", endpoint_keys)
        self.assertIn("endpoint:https://198.51.100.20/help", endpoint_keys)
        session = next(
            event for event in events if event.asset_type == "browser_session"
        )
        self.assertEqual(session.facts["cookie_count"], 1)
        self.assertNotIn("dom", session.facts)
        form = next(event for event in events if event.asset_type == "form")
        self.assertEqual(form.facts["method"], "POST")
        self.assertEqual(form.facts["index"], 0)
        self.assertEqual(form.facts["fields"][1]["type"], "password")

    def test_builds_only_observed_form_shape_parameters(self) -> None:
        adapter = PlaywrightAdapter(session_root="/tmp/aired-browser-test")
        command = adapter.build_command(
            Action(
                "browse_http",
                "http://192.0.2.15:8080/login",
                {
                    "operation": "submit_form",
                    "form_index": 0,
                    "fields": {"username": "alice", "password": "secret"},
                },
            )
        )
        self.assertEqual(command[command.index("--operation") + 1], "submit_form")
        self.assertEqual(command[command.index("--form-index") + 1], "0")
        self.assertEqual(
            json.loads(command[command.index("--fields-json") + 1])["username"],
            "alice",
        )
        with self.assertRaisesRegex(ValueError, "navigate does not accept"):
            adapter.build_command(
                Action(
                    "browse_http",
                    "http://192.0.2.15:8080/login",
                    {"fields": {"username": "alice"}},
                )
            )

    def test_rejects_unbounded_session_name(self) -> None:
        with self.assertRaises(ValueError):
            PlaywrightAdapter().build_command(
                Action(
                    "browse_http",
                    "http://192.0.2.15:8080/",
                    {"session": "../../shared"},
                )
            )


if __name__ == "__main__":
    unittest.main()
