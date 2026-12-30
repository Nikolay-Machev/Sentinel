"""Export a deliberately small, public connector-evidence snapshot."""
import argparse
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, StrictBool, ValidationError

from .agent import Assessment, validate_assessment
from .connectors import REPO, verified_repository, verified_branch
from .integrity import seal, verify, read_record, EvidenceIntegrityError
from .reports import ReportStore


class PublicEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    source: Literal["sprites-custom-api"] = "sprites-custom-api"
    repository: Literal["Nikolay-Machev/Sentinel"] = REPO
    verified_at: AwareDatetime
    archived: StrictBool
    default_branch_is_main: StrictBool
    main_protected: StrictBool | None = None
    evidence_version: Literal[1] | None = None
    evidence_digest: str | None = None


def from_report(report: Assessment) -> PublicEvidence:
    validate_assessment(report)
    if report.environment == "public-demo" or not verify(report.model_dump(mode="json")):
        raise ValueError("A new checksummed private connector assessment is required.")
    checks = {c.id: c for c in report.checks}
    repository = checks.get("repository")
    decision = repository.decision if repository and repository.kind == "live" else None
    data = verified_repository(decision)
    if (not data or decision.assessment_run_id != report.run_id
            or decision.policy_binding != report.policy_binding):
        raise ValueError("A verified live repository read from this run is required.")
    branch = checks.get("branch")
    branch_decision = branch.decision if branch and branch.kind == "live" else None
    branch_data = verified_branch(branch_decision)
    protected = None
    if (not data["archived"] and data["default_branch"] == "main" and branch_data
            and branch_decision.assessment_run_id == report.run_id
            and branch_decision.policy_binding == report.policy_binding):
        protected = branch_data["protected"]
    return seal(PublicEvidence(verified_at=report.completed_at, archived=data["archived"],
                               default_branch_is_main=data["default_branch"] == "main",
                               main_protected=protected))


def load_evidence(path: Path) -> PublicEvidence | None:
    try:
        with path.open("rb") as handle:
            content = handle.read(4097)
        if len(content) > 4096:
            return None
        return read_record(content, PublicEvidence)
    except (OSError, ValidationError, EvidenceIntegrityError):
        return None


def write_evidence(evidence: PublicEvidence, path: Path) -> None:
    verify(evidence.model_dump(mode="json"))
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as handle:
            temp = Path(handle.name)
            handle.write(evidence.model_dump_json())
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    finally:
        if temp is not None and temp.exists():
            temp.unlink()


def main():
    parser = argparse.ArgumentParser(description="Export only sanitized, verified public GitHub evidence.")
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = ReportStore(args.report).load()
    except EvidenceIntegrityError:
        parser.error("Private assessment evidence is invalid; run a fresh assessment.")
    if report is None:
        parser.error("No private assessment report found.")
    try:
        evidence = from_report(report)
    except ValueError as error:
        parser.error(str(error))
    write_evidence(evidence, args.out)
    print("Verified public connector snapshot exported.")


if __name__ == "__main__":
    main()
