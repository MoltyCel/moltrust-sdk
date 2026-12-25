"""sign_request: the headers an agent sends to a shop with requireHolderProof.

That the Express and Hono middleware accept them is checked over real HTTP in
src/invariants/sign-request.test.ts.
"""

import base64
import re
import sys

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)

from moltrust import sign_request

DID = "did:moltrust:00000000000000c3"
KEY = Ed25519PrivateKey.generate()
SEED = KEY.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())


def sign(**changes):
    args = {"did": DID, "private_key": SEED, "method": "post", "url": "https://b.example/buy"}
    args.update(changes)
    return sign_request(**args)


def verify(headers, method, authority, path, query):
    """Raises unless the signature is over exactly these four values."""
    params = headers["Signature-Input"][len("sig1="):]
    base = (
        f'"@method": {method}\n"@authority": {authority}\n"@path": {path}\n"@query": {query}\n'
        f'"@signature-params": {params}'
    )
    value = re.fullmatch(r"sig1=:([A-Za-z0-9+/]{86}==):", headers["Signature"]).group(1)
    KEY.public_key().verify(base64.b64decode(value), base.encode("ascii"))


def test_headers():
    headers = sign()
    assert headers["X-Agent-DID"] == DID
    assert re.fullmatch(
        r'sig1=\("@method" "@authority" "@path" "@query"\);created=\d+;nonce="[0-9a-f-]{36}"'
        r';keyid="did:moltrust:00000000000000c3#key-1";alg="ed25519"',
        headers["Signature-Input"],
    )
    verify(headers, "POST", "b.example", "/buy", "?")


def test_seed_as_hex_and_key_id():
    headers = sign(private_key=SEED.hex(), key_id=DID + "#key-2")
    assert f'keyid="{DID}#key-2"' in headers["Signature-Input"]
    verify(headers, "POST", "b.example", "/buy", "?")


@pytest.mark.parametrize(
    "url, authority, path, query",
    [
        ("https://B.Example:443/buy?", "b.example", "/buy", "?"),
        ("http://b.example:80", "b.example", "/", "?"),
        ("https://b.example:8443/a b?q=é#part", "b.example:8443", "/a%20b", "?q=%C3%A9"),
        ("https://bücher.example/x", "xn--bcher-kva.example", "/x", "?"),
        ("http://[::1]:8080/a/./b/../c?x=1", "[::1]:8080", "/a/c", "?x=1"),
    ],
)
def test_signed_parts_of_the_url(url, authority, path, query):
    verify(sign(url=url), "POST", authority, path, query)


def test_two_calls_give_two_nonces():
    assert sign()["Signature-Input"] != sign()["Signature-Input"]


@pytest.mark.parametrize(
    "name, value",
    [
        ("did", "moltrust:abc"),
        ("did", 'did:moltrust:a"b'),
        ("did", DID + "#key-1"),
        ("did", "did:moltrust:a\r\nb"),
        ("key_id", "did:moltrust:other#key-1"),
        ("key_id", DID + "#key 1"),
        ("method", ""),
        ("method", "GET /"),
        ("url", "/buy"),
        ("url", "ftp://b.example/buy"),
        ("private_key", "ab" * 31),
        ("private_key", bytes(64)),
        ("private_key", None),
    ],
)
def test_refused(name, value):
    with pytest.raises(ValueError):
        sign(**{name: value})


def test_refused_key_is_not_in_the_message():
    secret = SEED.hex() + "zz"
    with pytest.raises(ValueError) as exc:
        sign(private_key=secret)
    assert secret[:8] not in str(exc.value)


def test_without_cryptography_the_error_names_the_extra(monkeypatch):
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.asymmetric.ed25519", None)
    with pytest.raises(ImportError, match=r"moltrust\[holder-proof\]"):
        sign()
