import os
from pathlib import Path
import tempfile
import unittest

from offensive_agent.browser_worker import (
    http_request_allowed,
    load_storage_state,
    same_host,
    save_storage_state,
    truncate_utf8,
    web_socket_allowed,
)


class BrowserWorkerSupportTest(unittest.TestCase):
    def test_exact_host_network_boundary(self) -> None:
        self.assertTrue(same_host("https://shop.example.test/api", "shop.example.test"))
        self.assertTrue(same_host("wss://shop.example.test/socket", "shop.example.test"))
        self.assertFalse(same_host("https://cdn.example.test/a.js", "shop.example.test"))
        self.assertFalse(
            same_host("https://shop.example.test.evil.invalid/", "shop.example.test")
        )
        self.assertTrue(
            http_request_allowed("https://shop.example.test/api", "shop.example.test")
        )
        self.assertFalse(
            http_request_allowed("ftp://shop.example.test/file", "shop.example.test")
        )
        self.assertTrue(
            web_socket_allowed("wss://shop.example.test/socket", "shop.example.test")
        )
        self.assertFalse(
            web_socket_allowed("https://shop.example.test/socket", "shop.example.test")
        )

    def test_storage_state_is_atomic_private_and_hash_verified(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            state_path = Path(temporary) / "mission_test" / "anonymous.json"
            state = {"cookies": [], "origins": []}
            saved_hash = save_storage_state(state_path, state)
            loaded, loaded_hash = load_storage_state(state_path)
            self.assertEqual(loaded, state)
            self.assertEqual(loaded_hash, saved_hash)
            self.assertEqual(os.stat(state_path).st_mode & 0o777, 0o600)
            self.assertEqual(os.stat(state_path.parent).st_mode & 0o777, 0o700)

    def test_utf8_truncation_does_not_split_characters(self) -> None:
        self.assertEqual(truncate_utf8("가나다", 4), "가")


if __name__ == "__main__":
    unittest.main()
