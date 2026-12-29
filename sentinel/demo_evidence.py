"""Export a deliberately small, public connector-evidence snapshot."""
import argparse
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, StrictBool, ValidationError

from .agent import Assessment
from .connectors import REPO
from .models import Verdict
from .reports import ReportStore


class PublicEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    source: Literal["sprites-custom-api"] = "sprites-custom-api"
    repository: Literal["Nikolay-Machev/Sentinel"] = REPO
    verified_at: AwareDatetime
    archived: StrictBool
    default_branch_is_main: StrictBool
    main_protected: StrictBool | None = None


def from_report(report: Assessment) -> PublicEvidence:
    checks = {c.id: c for c in report.checks}
    repository = checks.get("repository")
    decision = repository.decision if repository else None
    data = decision.result if decision else None
    if not (decision and decision.verdict == Verdict.ALLOW and decision.executed
            and decision.mode == "enforced" and data
            and data.get("source") == "sprites-custom-api" and data.get("repository") == REPO
            and data.get("visibility") == "public" and isinstance(data.get("archived"), bool)
            and isinstance(data.get("default_branch"), str)):
        raise ValueError("A verified live repository read is required.")
    branch = checks.get("branch")
    branch_decision = branch.decision if branch else None
    branch_data = branch_decision.result if branch_decision else None
    protected = None
    if (branch_decision and branch_decision.verdict == Verdict.ALLOW and branch_decision.executed
            and branch_decision.mode == "enforced" and branch_data
            and branch_data.get("source") == "sprites-custom-api" and branch_data.get("repository") == REPO
            and branch_data.get("branch") == "main" and isinstance(branch_data.get("protected"), bool)):
        protected = branch_data["protected"]
    return PublicEvidence(verified_at=report.completed_at, archived=data["archived"],
                          default_branch_is_main=data["default_branch"] == "main",
                          main_protected=protected)


def load_evidence(path: Path) -> PublicEvidence | None:
    try:
        with path.open("rb") as handle:
            content = handle.read(4097)
        if len(content) > 4096:
            return None
        return PublicEvidence.model_validate_json(content)
    except (OSError, ValidationError):
        return None


def write_evidence(evidence: PublicEvidence, path: Path) -> None:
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
    report = ReportStore(args.report).load()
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
