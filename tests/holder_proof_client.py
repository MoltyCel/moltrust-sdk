"""Agent for src/invariants/sign-request.test.ts: signs with sign_request and sends with httpx.

Reads {did, seed, requests: [{method, url, signUrl?, keyId?, times?}]} from stdin and
prints the JSON answer of the server for each send.
"""

import json
import os
import sys

import httpx

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from moltrust import sign_request  # noqa: E402


def main() -> None:
    job = json.load(sys.stdin)
    answers = []
    with httpx.Client(trust_env=False) as client:
        for spec in job["requests"]:
            request = client.build_request(spec["method"], spec["url"])
            request.headers.update(
                sign_request(
                    did=job["did"],
                    private_key=job["seed"],
                    method=spec["method"],
                    url=spec.get("signUrl", request.url),
                    key_id=spec.get("keyId"),
                )
            )
            for _ in range(spec.get("times", 1)):
                answers.append(client.send(request).json())
    print(json.dumps(answers))


if __name__ == "__main__":
    main()
