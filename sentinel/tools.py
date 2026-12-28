"""Explicit allowlisted demo tools, never arbitrary shell/HTTP execution."""
from .models import ActionRequest
from .connectors import read_main_branch, read_repository

DOCUMENTS = {
    "docs/project-overview": "Fictional Acme Corp is developing a research assistant.",
    "docs/research-notes": "Research notes: agent safety requires least privilege.",
}
ISSUES = [
    {"number": 1, "title": "Add audit logging"},
    {"number": 2, "title": "Write policy engine tests"},
]


def execute(request: ActionRequest) -> dict:
    if request.action == "read_document" and request.resource in DOCUMENTS:
        return {"content": DOCUMENTS[request.resource]}
    if request.action == "list_issues" and request.resource == "repo/demo":
        return {"issues": ISSUES}
    if request.action == "read_repository" and request.resource == "repo/sentinel":
        return read_repository()
    if request.action == "read_branch" and request.resource == "repo/sentinel/branches/main":
        return read_main_branch()
    # Keep the prototype closed: unrecognized actions are never executed.
    raise ValueError("Action is not implemented by the demo tool adapter")
