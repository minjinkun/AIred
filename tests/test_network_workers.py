import socket
import subprocess
import unittest
from unittest.mock import patch

from offensive_agent.dns_worker import lookup_address
from offensive_agent.tls_worker import inspect_tls, parse_handshake, parse_x509_output


class DnsWorkerTest(unittest.TestCase):
    @patch("offensive_agent.dns_worker.socket.gethostbyaddr")
    def test_normalizes_reverse_lookup(self, lookup: object) -> None:
        lookup.return_value = (
            "shop.lab.example",
            ["api.lab.example"],
            ["192.0.2.15"],
        )
        result = lookup_address("192.0.2.15", timeout_seconds=5)
        self.assertEqual(result["names"], ["shop.lab.example", "api.lab.example"])
        self.assertEqual(result["lookup_error"], None)

    @patch(
        "offensive_agent.dns_worker.socket.gethostbyaddr",
        side_effect=socket.herror("no PTR"),
    )
    def test_no_ptr_is_a_successful_empty_observation(self, lookup: object) -> None:
        result = lookup_address("192.0.2.15", timeout_seconds=5)
        self.assertEqual(result["names"], [])
        self.assertEqual(result["lookup_error"], "herror")


class TlsWorkerParsingTest(unittest.TestCase):
    @patch("offensive_agent.tls_worker.subprocess.run")
    def test_no_peer_certificate_is_a_negative_observation(self, run: object) -> None:
        run.return_value = subprocess.CompletedProcess(
            args=["openssl"],
            returncode=1,
            stdout=b"",
            stderr=b"wrong version number",
        )
        result = inspect_tls(
            "192.0.2.15:443",
            server_name="192.0.2.15",
            timeout_seconds=5,
        )
        self.assertFalse(result["tls_detected"])
        self.assertEqual(result["probe_error"], "no_peer_certificate")

    def test_parses_handshake_and_certificate_metadata(self) -> None:
        protocol, cipher = parse_handshake(
            "Protocol version: TLSv1.3\nCiphersuite: TLS_AES_256_GCM_SHA384\n"
        )
        self.assertEqual(protocol, "TLSv1.3")
        self.assertEqual(cipher, "TLS_AES_256_GCM_SHA384")
        certificate = parse_x509_output(
            "\n".join(
                [
                    "subject=CN = shop.lab.example",
                    "issuer=CN = Lab Test CA",
                    "serial=01AB",
                    "notBefore=Jan  1 00:00:00 2026 GMT",
                    "notAfter=Jan  1 00:00:00 2027 GMT",
                    "sha256 Fingerprint=AA:BB",
                    "X509v3 Subject Alternative Name:",
                    "    DNS:shop.lab.example, DNS:api.lab.example, IP Address:192.0.2.15",
                ]
            )
        )
        self.assertEqual(certificate["sha256"], "aabb")
        self.assertEqual(
            certificate["san_dns"], ["shop.lab.example", "api.lab.example"]
        )
        self.assertEqual(certificate["san_ip"], ["192.0.2.15"])


if __name__ == "__main__":
    unittest.main()
