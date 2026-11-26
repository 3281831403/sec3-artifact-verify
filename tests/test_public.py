import hashlib
import hmac

from engine.artv.check import (
    artifact_batch,
    check_digest,
    digest_of,
    parse_manifest,
    verify_signature,
)

KEY = b"release-signing-key"


def _sign_digest(digest):
    return hmac.new(KEY, digest.encode("utf-8"), hashlib.sha256).hexdigest()


def _sign_name(name):
    return hmac.new(KEY, name.encode("utf-8"), hashlib.sha256).hexdigest()


def test_parse_manifest_normalizes_entries_and_reports_issues():
    digest = hashlib.sha256(b"alpha").hexdigest()
    doc = {
        "artifacts": [
            {
                "name": "alpha.bin",
                "digest": digest,
                "algorithm": "sha256",
                "signature": _sign_digest(digest),
                "size": 5,
            },
            {
                "name": "beta.bin",
                "algorithm": "sha256",
                "signature": _sign_digest("beta"),
                "size": 4,
            },
        ]
    }

    parsed = parse_manifest(doc)

    assert set(parsed["entries"]) == {"alpha.bin", "beta.bin"}
    assert parsed["entries"]["alpha.bin"]["digest"] == digest
    assert any("digest" in issue.lower() for issue in parsed["issues"])


def test_digest_calculation_uses_declared_algorithm():
    data = b"artifact-payload"

    assert digest_of(data, "sha1") == hashlib.sha1(data).hexdigest()
    assert digest_of(data, "sha512") == hashlib.sha512(data).hexdigest()


def test_digest_check_rejects_truncated_expected_digest():
    data = b"artifact-payload"
    full = hashlib.sha256(data).hexdigest()
    entry = {
        "name": "payload.bin",
        "algorithm": "sha256",
        "digest": full,
        "size": len(data),
    }

    assert check_digest(data, entry) is True
    assert check_digest(data, {**entry, "digest": full[:8]}) is False


def test_signature_must_cover_digest():
    digest = hashlib.sha256(b"artifact-payload").hexdigest()
    entry = {
        "name": "payload.bin",
        "algorithm": "sha256",
        "digest": digest,
        "signature": _sign_digest(digest),
        "size": 16,
    }

    name_only = {**entry, "signature": _sign_name("payload.bin")}

    assert verify_signature(entry, KEY) is True
    assert verify_signature(name_only, KEY) is False


def test_batch_keeps_two_artifacts_independent():
    first = b"first-XX"
    declared_first = b"first-01"
    second = b"second-1"
    first_digest = hashlib.sha256(declared_first).hexdigest()
    second_digest = hashlib.sha256(second).hexdigest()
    first_entry = {
        "name": "first.bin",
        "algorithm": "sha256",
        "digest": first_digest,
        "signature": _sign_digest(first_digest),
        "size": len(first),
    }
    second_entry = {
        "name": "second.bin",
        "algorithm": "sha256",
        "digest": second_digest,
        "signature": _sign_digest(second_digest),
        "size": len(second),
    }

    report = artifact_batch(
        [
            {"artifact": first, "entry": first_entry},
            {"artifact": second, "entry": second_entry},
        ],
        {"algorithms": ["sha256"], "key": KEY},
    )

    assert len(first) == len(declared_first)
    assert [result["admitted"] for result in report["results"]] == [False, True]
    assert report["all_admitted"] is False