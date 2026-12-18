"""Disclosure catalogue, recycle bin, status/metadata edits, and artifact routes."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING

from fastapi import HTTPException, Query
from fastapi.responses import FileResponse

from ...db import DISCLOSURE_TRASH_RETENTION_DAYS
from ...utils import path_is_within
from ..schemas import (
    _DEDUPE_KEY_PATTERN,
    DisclosureIdentityRequest,
    DisclosurePurgeRequest,
    DisclosureStatus,
    DisclosureStatusRequest,
    DisclosureUpdateRequest,
    HistoryDisclosureLinkRequest,
)

if TYPE_CHECKING:
    from ..server import _AppContext

def register_disclosure_routes(ctx: _AppContext) -> None:
    app = ctx.app
    store = ctx.store

    @app.post("/api/disclosures/from-history", status_code=201)
    def create_disclosure_from_history(
        request: HistoryDisclosureLinkRequest,
    ) -> dict:
        try:
            identity = store.register_history_disclosure(
                request.run_id, request.vuln_id
            )
        except ValueError as e:
            raise HTTPException(status_code=409, detail=str(e)) from e
        return {"ok": True, **identity}

    @app.get("/api/disclosures")
    def list_disclosures(
        status: DisclosureStatus | None = None,
        project: str | None = Query(
            default=None,
            min_length=1,
            max_length=128,
            pattern=r"^[A-Za-z0-9._-]+$",
        ),
        q: str | None = Query(default=None, max_length=256),
    ) -> dict:
        entries = store.list_disclosed(status=status, project=project, search=q)
        return {
            "entries": entries,
            "matches": len(entries),
            "query": (q or "").strip(),
            **store.disclosed_summary(),
        }

    @app.get("/api/disclosures/artifact")
    def disclosure_artifact(
        project: str = Query(
            min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._-]+$"
        ),
        dedupe_key: str = Query(
            min_length=71, max_length=71, pattern=_DEDUPE_KEY_PATTERN
        ),
        artifact: int = Query(ge=0, le=32),
    ) -> FileResponse:
        resolved = store.get_disclosed_artifact(project, dedupe_key, artifact)
        if resolved is None:
            raise HTTPException(
                status_code=404, detail="Disclosure artifact not found."
            )
        path = resolved["path"]
        if not path_is_within(path, ctx.settings.results_dir) or not os.path.isfile(
            path
        ):
            raise HTTPException(
                status_code=404, detail="Disclosure artifact not found."
            )
        return FileResponse(path, filename=os.path.basename(path))

    @app.post("/api/disclosures/status")
    def set_disclosure_status(request: DisclosureStatusRequest) -> dict:
        if not store.set_disclosed_status(
            request.project, request.dedupe_key, request.status
        ):
            raise HTTPException(status_code=404, detail="Disclosed bug not found.")
        return {"ok": True, **store.disclosed_summary()}

    @app.get("/api/disclosures/trash")
    def list_disclosure_trash(
        project: str | None = Query(
            default=None,
            min_length=1,
            max_length=128,
            pattern=r"^[A-Za-z0-9._-]+$",
        ),
        q: str | None = Query(default=None, max_length=256),
    ) -> dict:
        entries = store.list_disclosure_trash(project=project, search=q)
        all_entries = (
            store.list_disclosure_trash()
            if project is not None or (q or "").strip()
            else entries
        )
        return {
            "entries": entries,
            "matches": len(entries),
            "total": len(all_entries),
            "projects": sorted({entry["project"] for entry in all_entries}),
            "retention_days": DISCLOSURE_TRASH_RETENTION_DAYS,
        }

    @app.post("/api/disclosures/trash")
    def trash_disclosure(request: DisclosureIdentityRequest) -> dict:
        moved = store.trash_disclosure(request.project, request.dedupe_key)
        if not moved:
            raise HTTPException(status_code=404, detail="Disclosure not found.")
        return {
            "ok": True,
            "retention_days": DISCLOSURE_TRASH_RETENTION_DAYS,
            **store.disclosed_summary(),
        }

    @app.post("/api/disclosures/restore")
    def restore_disclosure(request: DisclosureIdentityRequest) -> dict:
        if not store.restore_disclosure(request.project, request.dedupe_key):
            raise HTTPException(
                status_code=404, detail="Disclosure trash record not found."
            )
        return {"ok": True, **store.disclosed_summary()}

    @app.post("/api/disclosures/trash/purge")
    def purge_all_disclosure_trash() -> dict:
        removed = store.purge_all_trashed_disclosures()
        return {"ok": True, "removed": removed, **store.disclosed_summary()}

    @app.post("/api/disclosures/trash/purge-selected")
    def purge_selected_disclosure_trash(request: DisclosurePurgeRequest) -> dict:
        removed = store.purge_trashed_disclosures(
            (entry.project, entry.dedupe_key) for entry in request.entries
        )
        return {"ok": True, "removed": removed, **store.disclosed_summary()}

    @app.put("/api/disclosures")
    def update_disclosure(request: DisclosureUpdateRequest) -> dict:
        metadata = request.model_dump(exclude={"project", "dedupe_key", "cve_ids"})
        try:
            updated = store.update_disclosed_entry(
                request.project,
                request.dedupe_key,
                metadata,
                cve_ids=request.cve_ids,
            )
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e)) from e
        if not updated:
            raise HTTPException(status_code=404, detail="Disclosed bug not found.")
        entry = next(
            (
                item
                for item in store.list_disclosed(project=request.project)
                if item["dedupe_key"] == request.dedupe_key
            ),
            None,
        )
        return {"entry": entry}
