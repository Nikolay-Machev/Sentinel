"""Durable latest-assessment storage, separate from the append-only audit log."""
import os
from pathlib import Path
from tempfile import NamedTemporaryFile

from .agent import Assessment, validate_assessment
from .integrity import read_record, EvidenceIntegrityError

MAX_PRIVATE_REPORT_BYTES = 8 * 1024 * 1024


class ReportStore:
    def __init__(self, path: Path):
        self.path = path

    def save(self, report: Assessment) -> None:
        validate_assessment(report)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = None
        try:
            with NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=self.path.parent,
                prefix=".assessment-", delete=False,
            ) as handle:
                temporary = Path(handle.name)
                handle.write(report.model_dump_json())
                handle.flush()
                os.fsync(handle.fileno())
            # Readers see a complete old or new report, never a partial write.
            os.replace(temporary, self.path)
        finally:
            if temporary is not None and temporary.exists():
                temporary.unlink()

    def load(self) -> Assessment | None:
        try:
            with self.path.open("rb") as handle:
                content = handle.read(MAX_PRIVATE_REPORT_BYTES + 1)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise EvidenceIntegrityError("Assessment unreadable.") from exc
        if len(content) > MAX_PRIVATE_REPORT_BYTES:
            raise EvidenceIntegrityError("Assessment exceeds the evidence size limit.")
        return validate_assessment(read_record(content, Assessment))
