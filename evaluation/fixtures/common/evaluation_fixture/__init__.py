"""Small, trusted evaluation application; contains no exploit code."""

import json


def health_body() -> bytes:
    return json.dumps({"status": "ok", "scope": "controlled-evaluation-fixture"},
                      sort_keys=True).encode("utf-8")
