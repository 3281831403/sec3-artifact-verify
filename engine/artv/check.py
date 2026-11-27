"""Verification of downloaded release artifacts against a published manifest.

The checks in this module are content based: an artifact is admitted only when
the bytes hash to the published digest with the declared algorithm, the
signature covers that digest, the algorithm is allowed by policy, and (when
the manifest declares one) the size matches. File names and sizes alone never
establish integrity.

The verification entry points (``parse_manifest``, ``check_digest``,
``check_algorithm``, ``verify_signature``, ``admit`` and ``artifact_batch``)
stay total on malformed manifests, entries and batch items: invalid shapes
produce issue strings, ``False`` flags or rejected decisions instead of
raising. ``digest_of`` reports an unknown algorithm by raising
``ValueError``; the check functions catch that and turn it into a failed
check. Batch verification keeps one independent result per item, so a
malformed or tampered item cannot stop or influence verification of another
item in the same batch.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping

KNOWN_ALGORITHMS = {
    "sha1": hashlib.sha1,
    "sha256": hashlib.sha256,
    "sha512": hashlib.sha512,
}

SIGNATURE_SCHEME = "hmac-sha256"

_BYTES_LIKE = (bytes, bytearray, memoryview)


def _entries(doc):
    """Return the dict entries carried by a manifest document.

    Accepts the published ``{"artifacts": [...]}`` / ``{"entries": [...]}``
    shapes and a bare list/tuple. Any other document shape yields no entries
    rather than raising.
    """
    if isinstance(doc, Mapping):
        raw = doc.get("artifacts")
        if raw is None:
            raw = doc.get("entries")
        if raw is None:
            raw = []
    elif isinstance(doc, (list, tuple)):
        raw = doc
    else:
        raw = []
    if not isinstance(raw, (list, tuple)):
        return []
    return [item for item in raw if isinstance(item, dict)]


def _key_bytes(key):
    if isinstance(key, str):
        return key.encode("utf-8")
    return key


def parse_manifest(doc) -> dict:
    """Normalize a published manifest into name keyed entries and issues."""
    entries = {}
    for item in _entries(doc):
        name = item.get("name")
        normalized = {
            "name": name,
            "digest": item.get("digest"),
            "algorithm": item.get("algorithm"),
            "signature": item.get("signature"),
            "size": item.get("size"),
        }
        try:
            entries[name] = normalized
        except TypeError:
            # An unhashable name (e.g. a list) is malformed metadata; keep
            # parsing instead of dropping the whole manifest.
            entries[str(name)] = normalized
    return {"entries": entries, "issues": validate_manifest(doc)}


def digest_of(data, alg) -> str:
    """Return the hexadecimal digest of data for the requested algorithm.

    The algorithm is taken from the declaration; it is never silently
    replaced. Unknown or missing algorithms raise ``ValueError``; callers that
    treat bad declarations as a failed check catch it.
    """
    if not isinstance(alg, str) or alg not in KNOWN_ALGORITHMS:
        raise ValueError(f"unsupported digest algorithm: {alg!r}")
    return KNOWN_ALGORITHMS[alg](data).hexdigest()


def check_digest(artifact, entry) -> bool:
    """Return whether the artifact content matches the full entry digest.

    The digest is recomputed with the algorithm declared by the entry and the
    complete hexadecimal value is compared in constant time. Missing,
    malformed or truncated digests, unknown algorithms and non byte content
    all yield ``False``; this function never raises for bad input.
    """
    if not isinstance(entry, Mapping):
        return False
    expected = entry.get("digest")
    alg = entry.get("algorithm")
    if not isinstance(expected, str) or not expected:
        return False
    if not isinstance(alg, str) or alg not in KNOWN_ALGORITHMS:
        return False
    if not isinstance(artifact, _BYTES_LIKE):
        return False
    try:
        actual = digest_of(artifact, alg)
        # Reject truncated/extended digests before the constant-time compare.
        if len(actual) != len(expected):
            return False
        return hmac.compare_digest(actual, expected)
    except (TypeError, ValueError):
        return False


def check_algorithm(entry, policy) -> bool:
    """Return whether the entry algorithm is known and accepted by policy.

    With a policy dict, ``policy["algorithms"]`` is the optional allow list.
    A list/tuple/set policy is accepted directly as an allow list. When no
    allow list is supplied, every known algorithm is accepted.
    """
    if not isinstance(entry, Mapping):
        return False
    alg = entry.get("algorithm")
    if not isinstance(alg, str) or alg not in KNOWN_ALGORITHMS:
        return False
    allowed = None
    if isinstance(policy, Mapping):
        allowed = policy.get("algorithms")
    elif isinstance(policy, (list, tuple, set, frozenset)):
        allowed = policy
    if allowed is None:
        return True
    try:
        return alg in allowed
    except TypeError:
        return False


def verify_signature(entry, key) -> bool:
    """Return whether the entry signature is valid under the supplied key.

    The HMAC material is the published digest hexadecimal string, so a
    signature that only covers the artifact name is rejected. A missing
    signature or digest, or a missing verification key, fails closed instead
    of passing. Malformed values yield ``False`` and never raise.
    """
    if not isinstance(entry, Mapping):
        return False
    signature = entry.get("signature")
    digest = entry.get("digest")
    if not isinstance(signature, str) or not signature:
        return False
    if not isinstance(digest, str) or not digest:
        return False
    if key is None:
        return False
    try:
        key_material = _key_bytes(key)
        if not isinstance(key_material, (bytes, bytearray, memoryview)):
            return False
        key_material = bytes(key_material)
        material = digest.encode("utf-8")
        expected = hmac.new(key_material, material, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, signature)
    except (TypeError, ValueError):
        return False


def _size_ok(artifact, entry) -> bool:
    """Check the optional declared size.

    Size is auxiliary to the digest. When the manifest declares a size it
    must match; when it does not, byte-like content is enough and the full
    digest check remains authoritative.
    """
    if not isinstance(entry, Mapping):
        return False
    if not isinstance(artifact, _BYTES_LIKE):
        return False
    declared = entry.get("size")
    if declared is None:
        return True
    try:
        return len(artifact) == declared
    except TypeError:
        return False


def _reject(name=None) -> dict:
    """Fail-closed decision used for items that cannot be verified."""
    return {
        "name": name,
        "admitted": False,
        "size_ok": False,
        "content_ok": False,
        "algorithm_ok": False,
        "signature_ok": False,
        "reason": "rejected",
    }


def admit(artifact, entry, policy) -> dict:
    """Run admission checks and report the decision.

    Admission requires an allowed declared algorithm, content matching the
    full published digest, a signature covering that digest under the policy
    key, and the declared size (if any) to match. Any failed check rejects the
    artifact. Malformed arguments produce a rejected decision rather than an
    exception.
    """
    name = entry.get("name") if isinstance(entry, Mapping) else None
    try:
        key = policy.get("key") if isinstance(policy, Mapping) else None

        algorithm_ok = check_algorithm(entry, policy)
        content_ok = check_digest(artifact, entry)
        signature_ok = verify_signature(entry, key)
        size_ok = _size_ok(artifact, entry)

        admitted = bool(
            algorithm_ok and content_ok and signature_ok and size_ok
        )
        return {
            "name": name,
            "admitted": admitted,
            "size_ok": bool(size_ok),
            "content_ok": bool(content_ok),
            "algorithm_ok": bool(algorithm_ok),
            "signature_ok": bool(signature_ok),
            "reason": "admitted" if admitted else "rejected",
        }
    except Exception:
        # Last-resort fail-closed branch; individual checks are already total.
        return _reject(name)


def validate_manifest(doc) -> list[str]:
    """Return the list of problems found in the published manifest."""
    issues = []
    for item in _entries(doc):
        name = str(item.get("name") or "<unnamed>")
        if not item.get("digest"):
            issues.append(f"{name}: missing digest")
        alg = item.get("algorithm")
        if not alg:
            issues.append(f"{name}: missing algorithm")
        elif alg not in KNOWN_ALGORITHMS:
            issues.append(f"{name}: unknown algorithm {alg}")
        if not item.get("signature"):
            issues.append(f"{name}: missing signature")
    return issues


def _verify_batch_item(item, policy) -> dict:
    """Return one independent decision, never raising for a bad item shape."""
    try:
        if isinstance(item, Mapping):
            artifact = item.get("artifact", b"")
            raw_entry = item.get("entry")
            if raw_entry is None:
                entry = {}
            elif isinstance(raw_entry, Mapping):
                entry = raw_entry
            else:
                # Entry metadata with a wrong shape (for example a string or
                # number) is untrustworthy: reject just this artifact.
                return _reject(item.get("name"))
        elif isinstance(item, (tuple, list)):
            if len(item) != 2:
                return _reject()
            artifact, raw_entry = item
            if isinstance(raw_entry, Mapping):
                entry = raw_entry
            elif raw_entry is None:
                entry = {}
            else:
                return _reject()
        else:
            # A bare string/number/None item cannot identify an artifact/entry.
            return _reject()
        return admit(artifact, entry, policy)
    except Exception:
        return _reject()


def artifact_batch(items, policy) -> dict:
    """Verify a batch of artifacts and return per artifact decisions.

    Each item is verified independently against its own manifest entry. There
    is no cross-item cache, published entries are never mutated, and a
    malformed item yields its own rejected result without interrupting the
    batch. Repeating the same batch therefore yields identical results.
    """
    results = []
    if items is None:
        items = []
    for item in items:
        results.append(_verify_batch_item(item, policy))
    admitted = sum(1 for result in results if result["admitted"])
    return {
        "results": results,
        "admitted": admitted,
        "rejected": len(results) - admitted,
        "all_admitted": admitted == len(results),
    }
