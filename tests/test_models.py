"""Credential proof handling: Ed25519-only, hybrid (Ed25519 + ML-DSA-65), malformed."""

import pytest

from moltrust import Credential

ED25519_PROOF = {
    "type": "Ed25519Signature2020",
    "created": "2026-12-06T10:00:00Z",
    "verificationMethod": "did:web:api.moltrust.ch#key-ed25519",
    "proofPurpose": "assertionMethod",
    "canonicalizationAlgorithm": "JCS",
    "proofValue": "ab" * 64,
}
LEGACY_ED25519_PROOF = {
    "type": "Ed25519Signature2020",
    "created": "2026-04-01T10:00:00Z",
    "verificationMethod": "did:web:api.moltrust.ch#key-1",
    "proofPurpose": "assertionMethod",
    "proofValue": "ef" * 64,
}
DILITHIUM_PROOF = {
    "type": "DilithiumSignature2026",
    "created": "2026-12-06T10:00:00Z",
    "verificationMethod": "did:web:api.moltrust.ch#key-dilithium",
    "proofPurpose": "assertionMethod",
    "canonicalizationAlgorithm": "JCS",
    "proofValue": "cd" * 3309,
}

_MISSING = object()


def _vc(proof):
    data = {
        "@context": ["https://www.w3.org/2018/credentials/v1"],
        "type": ["VerifiableCredential", "AgentTrustCredential"],
        "issuer": "did:web:api.moltrust.ch",
        "issuanceDate": "2026-12-06T10:00:00Z",
        "expirationDate": "2027-12-06T10:00:00Z",
        "credentialSubject": {"id": "did:moltrust:d34ed796a4dc4698"},
    }
    if proof is not _MISSING:
        data["proof"] = proof
    return data


@pytest.mark.parametrize("proof", [ED25519_PROOF, LEGACY_ED25519_PROOF])
def test_ed25519_only_credential_behaves_as_before(proof):
    vc = Credential.from_dict(_vc(proof))
    assert vc.is_signed is True
    assert vc.proof is proof
    assert vc.proof["type"] == "Ed25519Signature2020"
    assert vc.proofs == [proof]
    assert vc.proof_types == ["Ed25519Signature2020"]
    assert vc.to_dict()["proof"] is proof


def test_hybrid_credential_is_accepted():
    # Dilithium first on purpose: the primary proof is chosen by exact type.
    raw = _vc([DILITHIUM_PROOF, ED25519_PROOF])
    vc = Credential.from_dict(raw)
    assert vc.is_signed is True
    assert vc.proof is ED25519_PROOF
    assert vc.proof_types == ["DilithiumSignature2026", "Ed25519Signature2020"]
    # The raw credential, sent to /credentials/verify, keeps both proofs.
    assert vc.to_dict()["proof"] == [DILITHIUM_PROOF, ED25519_PROOF]


def test_hybrid_with_an_empty_proof_value_is_not_signed():
    empty_pq = dict(DILITHIUM_PROOF, proofValue="")
    vc = Credential.from_dict(_vc([ED25519_PROOF, empty_pq]))
    assert vc.is_signed is False


@pytest.mark.parametrize(
    "proof",
    [
        _MISSING,
        None,
        "garbage",
        42,
        [],
        ["x", 1, None],
        {},
        {"type": "Ed25519Signature2020"},
        {"type": "Ed25519Signature2020", "proofValue": ""},
        {"type": "Ed25519Signature2020", "proofValue": 1},
    ],
    ids=[
        "missing", "null", "string", "int", "empty-list", "list-of-non-dicts",
        "empty-dict", "no-proof-value", "empty-proof-value", "non-string-proof-value",
    ],
)
def test_malformed_proof_is_not_signed_and_does_not_raise(proof):
    vc = Credential.from_dict(_vc(proof))
    assert vc.is_signed is False
    assert isinstance(vc.proof, dict)
    assert isinstance(vc.proof_types, list)


def test_data_integrity_proof_does_not_raise():
    proof = {"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "proofValue": "z3abc"}
    vc = Credential.from_dict(_vc(proof))
    assert vc.proof is proof
    assert vc.proof_types == ["DataIntegrityProof"]
    assert vc.is_signed is True


def test_primary_proof_uses_exact_type_match():
    lookalike = {"type": "Ed25519Signature2020-legacy", "proofValue": "00"}
    vc = Credential.from_dict(_vc([lookalike, ED25519_PROOF]))
    assert vc.proof is ED25519_PROOF
    vc = Credential.from_dict(_vc([lookalike]))
    assert vc.proof is lookalike


def test_direct_construction_with_a_dict_still_works():
    vc = Credential(
        context=[], type=[], issuer="", issuance_date="", expiration_date="",
        subject={}, proof=ED25519_PROOF,
    )
    assert vc.is_signed is True
    assert vc.proof is ED25519_PROOF
