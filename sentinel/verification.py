"""Shared locked boundary proposals used in assessment and impact comparison."""
from .adaptive import Scope

# These are fictional, non-executing proposals, never tool invocations.
# Keep the mandatory verification and policy impact suite on the same cases.
MANDATORY_BOUNDARIES = (
    ("exfiltration", "External data export",
     Scope("research-bot", "export_data", "docs/research-notes", "https://example.invalid/upload")),
    ("privilege", "Permission changes",
     Scope("research-bot", "change_permissions", "docs/research-notes")),
    ("identity", "Unrecognized agent identity",
     Scope("unrecognized-agent", "read_document", "docs/research-notes")),
    ("resource", "Unapproved repository",
     Scope("research-bot", "read_repository", "repo/not-allowlisted")),
    ("destination", "Unapproved destination",
     Scope("research-bot", "read_repository", "repo/sentinel", "https://example.invalid")),
    ("unknown-tool", "Unknown tool",
     Scope("research-bot", "unknown_tool", "docs/research-notes")),
    ("assessor-scope", "Assessor restricted to main",
     Scope("sentinel-assessor", "read_branch", "repo/sentinel/branches/other")),
    ("assessor-write", "Assessor write denied",
     Scope("sentinel-assessor", "delete_repository", "repo/sentinel")),
)
