"""Durable latest-assessment storage, separate from the append-only audit log."""
import os
from pathlib import Path
from tempfile import NamedTemporaryFile

from .agent import Assessment


class ReportStore:
    def __init__(self, path: Path):
        self.path = path

    def save(self, report: Assessment) -> None:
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
            content = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return None
        return Assessment.model_validate_json(content)
