"""The agent's side of requireHolderProof: headers that prove its DID on one request.

The shop checks them in the Express or Hono middleware of @moltrust/sdk; the format
is in docs/invariants/holder-proof-per-request.md.

Needs the `cryptography` package: pip install "moltrust[holder-proof]".
"""

import base64
import re
import time
import uuid
from typing import Dict, Optional, Union

import httpx

_COMPONENTS = ("@method", "@authority", "@path", "@query")
# Printable ASCII without '"' and '\', which would end the quoted parameter.
_QUOTABLE = re.compile(r"[\x21\x23-\x5b\x5d-\x7e]+")


def _load_key(private_key: Union[bytes, str]):
    """Never puts the key, or a part of it, into an error message."""
    if isinstance(private_key, str) and re.fullmatch(r"[0-9a-fA-F]{64}", private_key):
        private_key = bytes.fromhex(private_key)
    if not isinstance(private_key, (bytes, bytearray)) or len(private_key) != 32:
        raise ValueError(
            "private_key must be the 32-byte Ed25519 seed, as bytes or 64 hex characters"
        )
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError as exc:
        raise ImportError(
            'sign_request needs the cryptography package: pip install "moltrust[holder-proof]"'
        ) from exc
    return Ed25519PrivateKey.from_private_bytes(bytes(private_key))


def sign_request(
    *,
    did: str,
    private_key: Union[bytes, str],
    method: str,
    url: Union[str, httpx.URL],
    key_id: Optional[str] = None,
) -> Dict[str, str]:
    """Headers that sign one request with the key of the agent's DID (RFC 9421).

    Call it for every request, right before sending: the result is good for this
    method, host, path and query only, once, for 60 seconds.

    did          DID the agent calls as.
    private_key  Ed25519 private key of that DID: the 32-byte seed, bytes or hex.
    method       Method of the request.
    url          Absolute URL the request is sent to, with its query. It is read
                 as httpx sends it; with httpx pass the URL of the built request.
    key_id       Entry under `authentication` in the DID document;
                 `<did>#key-1` until the key is rotated.

        with httpx.Client() as client:
            request = client.build_request("POST", "https://shop.example/buy", json=order)
            request.headers.update(sign_request(
                did=did, private_key=seed, method=request.method, url=request.url))
            client.send(request)
    """
    if (
        not isinstance(did, str)
        or not did.startswith("did:")
        or "#" in did
        or not _QUOTABLE.fullmatch(did)
    ):
        raise ValueError("did must be a DID")
    if key_id is None:
        key_id = f"{did}#key-1"
    if (
        not isinstance(key_id, str)
        or not key_id.startswith(f"{did}#")
        or not _QUOTABLE.fullmatch(key_id)
    ):
        raise ValueError("key_id must be a key of did, as <did>#<name>")
    if not isinstance(method, str) or not re.fullmatch(r"[A-Za-z]+", method):
        raise ValueError("method must be the method of the request")
    target = httpx.URL(url)
    if target.scheme not in ("http", "https") or not target.host:
        raise ValueError("url must be an absolute http or https URL")

    path, _, query = target.raw_path.decode("ascii").partition("?")
    values = {
        "@method": method.upper(),
        "@authority": target.netloc.decode("ascii").lower(),
        "@path": path or "/",
        "@query": "?" + query,
    }
    covered = " ".join(f'"{c}"' for c in _COMPONENTS)
    signature_params = (
        f"({covered});created={int(time.time())}"
        f';nonce="{uuid.uuid4()}";keyid="{key_id}";alg="ed25519"'
    )
    base = "\n".join(
        [f'"{c}": {values[c]}' for c in _COMPONENTS]
        + [f'"@signature-params": {signature_params}']
    )
    signature = _load_key(private_key).sign(base.encode("ascii"))

    return {
        "X-Agent-DID": did,
        "Signature-Input": f"sig1={signature_params}",
        "Signature": f"sig1=:{base64.b64encode(signature).decode('ascii')}:",
    }
