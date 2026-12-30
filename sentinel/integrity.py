"""Versioned record checksums. Detect corruption; not authentication or a signature."""
import hashlib
import hmac
import json


class EvidenceIntegrityError(ValueError):
    """Stored evidence could not be validated safely."""


def checksum(payload: dict) -> str:
    data = {k: v for k, v in payload.items() if k != "evidence_digest"}
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":"),
                                    ensure_ascii=True, allow_nan=False).encode()).hexdigest()


def seal(record):
    stamped = record.model_copy(update={"evidence_version": 1, "evidence_digest": None})
    return stamped.model_copy(update={"evidence_digest": checksum(stamped.model_dump(mode="json"))})


def verify(payload: dict) -> bool:
    """Return False for unsealed legacy evidence; reject invalid versioned evidence."""
    if not isinstance(payload, dict):
        raise EvidenceIntegrityError("Invalid evidence record.")
    version, digest = payload.get("evidence_version"), payload.get("evidence_digest")
    if version is None and digest is None:
        # New provenance can't be silently relabeled as an unsealed old record.
        decision = payload.get("decision")
        if (payload.get("execution_summary") is not None or payload.get("policy_binding") is not None
                or (isinstance(decision, dict) and decision.get("execution_status") is not None)):
            raise EvidenceIntegrityError("Expected evidence checksum is missing.")
        return False
    try:
        if (type(version) is not int or version != 1 or not isinstance(digest, str)
                or len(digest) != 64 or not digest.isascii()
                or not hmac.compare_digest(checksum(payload), digest)):
            raise EvidenceIntegrityError("Evidence checksum mismatch.")
    except (TypeError, ValueError, OverflowError) as exc:
        raise EvidenceIntegrityError("Evidence checksum mismatch.") from exc
    return True


def read_record(raw, model):
    try:
        payload = json.loads(raw)
        verified = verify(payload)
        record = model.model_validate(payload)
        if verified:
            verify(record.model_dump(mode="json"))
        return record
    except (ValueError, TypeError, UnicodeError, RecursionError) as exc:
        raise EvidenceIntegrityError("Stored evidence could not be validated.") from exc
