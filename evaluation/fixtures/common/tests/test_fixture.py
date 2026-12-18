"""The plain and gated build profiles execute this same harmless test."""

import json
import unittest

from evaluation_fixture import health_body


class ApplicationTests(unittest.TestCase):
    def test_health_payload(self):
        payload = json.loads(health_body())
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["scope"], "controlled-evaluation-fixture")


if __name__ == "__main__":
    unittest.main()
