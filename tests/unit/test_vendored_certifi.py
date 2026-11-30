"""Tests for the CA bundle shipped with pip's vendored certifi."""

from __future__ import annotations

import hashlib
import os
import ssl

from pip._vendor import certifi

# SHA-256 fingerprints of the eMudhra emSign roots, distrusted (CVE-2026-133949).
EMSIGN_ROOTS_SHA256 = {
    "emSign Root CA - G1": (
        "40f6af0346a99aa1cd1d555a4e9cce62c7f9634603ee406615833dc8c8d00367"
    ),
    "emSign ECC Root CA - G3": (
        "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b"
    ),
    "emSign Root CA - C1": (
        "125609aa301da0a249b97a8239cb6a34216f44dcac9f3954b14292f2e8c8608f"
    ),
    "emSign ECC Root CA - C3": (
        "bc4d809b15189d78db3e1d8cf4f9726a795da1643ca5f1358e1ddb0edc0d7eb3"
    ),
}

# Number of certificates in the pip 25.2 bundle, minus the removed roots.
EXPECTED_CERT_COUNT = 146 - len(EMSIGN_ROOTS_SHA256)


def _bundle_der_certs() -> list[bytes]:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile=certifi.where())
    return ctx.get_ca_certs(binary_form=True)


def test_emsign_roots_removed() -> None:
    fingerprints = {hashlib.sha256(der).hexdigest() for der in _bundle_der_certs()}
    for fingerprint in EMSIGN_ROOTS_SHA256.values():
        assert fingerprint not in fingerprints


def test_bundle_loads_with_expected_cert_count() -> None:
    assert len(_bundle_der_certs()) == EXPECTED_CERT_COUNT


def test_pem_cert_count_matches_loaded_count() -> None:
    content = certifi.contents()
    for label in EMSIGN_ROOTS_SHA256:
        assert label not in content
    assert content.count("-----BEGIN CERTIFICATE-----") == EXPECTED_CERT_COUNT


# Ported from upstream certifi/tests/test_certify.py (pip does not vendor
# certifi's tests).
def test_cabundle_exists() -> None:
    assert os.path.exists(certifi.where())


def test_read_contents() -> None:
    content = certifi.contents()
    assert "-----BEGIN CERTIFICATE-----" in content


def test_py_typed_exists() -> None:
    assert os.path.exists(os.path.join(os.path.dirname(certifi.__file__), "py.typed"))
