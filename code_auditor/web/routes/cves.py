"""CVE registry and interactive PoC WebSocket terminal routes."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import TYPE_CHECKING

from fastapi import HTTPException, Query, WebSocket

from ...utils import path_is_within
from .. import server as _server
from ..schemas import (
    _DEDUPE_KEY_PATTERN,
    _VULN_ID_PATTERN,
    CveImportRequest,
    _cve_references,
)
from ..terminal import serve_poc_terminal

if TYPE_CHECKING:
    from ..server import _AppContext

def register_cve_and_terminal_routes(ctx: _AppContext) -> None:
    app = ctx.app
    store = ctx.store

    @app.get("/api/cves")
    def list_cves(
        project: str | None = Query(
            default=None,
            min_length=1,
            max_length=128,
            pattern=r"^[A-Za-z0-9._-]+$",
        ),
    ) -> dict:
        entries = store.list_cves(project=project)
        all_entries = entries if project is None else store.list_cves()
        return {
            "entries": entries,
            "total": len(entries),
            "projects": sorted({entry["project"] for entry in all_entries}),
        }

    @app.get("/api/cves/candidates")
    def cve_import_candidates() -> dict:
        entries = store.list_cve_import_candidates()
        return {"entries": entries, "total": len(entries)}

    @app.post("/api/cves", status_code=201)
    def import_cve(request: CveImportRequest) -> dict:
        references = _cve_references(request)
        try:
            entry = store.import_cve(
                {
                    "cve_id": request.cve_id,
                    "dedupe_keys": request.dedupe_keys,
                    "cvss_score": request.cvss_score,
                    "severity": request.severity,
                    "cve_url": request.cve_url
                    or f"https://www.cve.org/CVERecord?id={request.cve_id}",
                    "project_url": request.project_url,
                    "references": references,
                }
            )
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e)) from e
        return {"entry": entry}

    @app.put("/api/cves/{cve_id}")
    def update_cve(cve_id: str, request: CveImportRequest) -> dict:
        normalized_id = cve_id.strip().upper()
        if normalized_id != request.cve_id:
            raise HTTPException(status_code=400, detail="CVE ID cannot be changed.")
        references = _cve_references(request)
        try:
            entry = store.update_cve(
                normalized_id,
                {
                    "dedupe_keys": request.dedupe_keys,
                    "cvss_score": request.cvss_score,
                    "severity": request.severity,
                    "cve_url": request.cve_url
                    or f"https://www.cve.org/CVERecord?id={normalized_id}",
                    "project_url": request.project_url,
                    "references": references,
                },
            )
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e)) from e
        if entry is None:
            raise HTTPException(status_code=404, detail="CVE not found.")
        return {"entry": entry}

    async def _serve_terminal(
        websocket: WebSocket,
        token: str,
        resolve_candidate: Callable[[], dict | None],
        *,
        missing_reason: str,
    ) -> None:
        """Authorize and serve one interactive terminal for a resolved target.

        Both terminal routes share the token/origin gate, the session limit,
        the managed-path check, and the active-session accounting; only target
        resolution and the not-found diagnostic differ. The resolver runs only
        after authorization so an unauthenticated caller cannot drive DB work.
        """
        if not _server._tokens_match(
            token, app.state.terminal_token
        ) or not _server._websocket_origin_allowed(websocket):
            await websocket.close(code=1008, reason="Terminal authorization failed.")
            return
        if app.state.active_terminals >= 16:
            await websocket.accept()
            await websocket.close(code=1008, reason="Terminal session limit reached.")
            return
        candidate = resolve_candidate()
        results_dir = ctx.settings.results_dir
        if candidate is None or not (
            path_is_within(candidate["output_dir"], results_dir)
            and path_is_within(candidate["poc_dir"], results_dir)
        ):
            await websocket.accept()
            await websocket.close(code=1008, reason=missing_reason)
            return
        app.state.active_terminals += 1
        try:
            await serve_poc_terminal(websocket, candidate)
        finally:
            app.state.active_terminals -= 1

    @app.websocket("/ws/terminal/{run_id}/{vuln_id}")
    async def poc_terminal(
        websocket: WebSocket,
        run_id: int,
        vuln_id: str,
        token: str = Query(default="", max_length=128),
    ) -> None:
        if run_id < 1 or re.fullmatch(_VULN_ID_PATTERN, vuln_id) is None:
            # A malformed request is rejected before target resolution; the
            # token/origin gate still applies.
            if not _server._tokens_match(
                token, app.state.terminal_token
            ) or not _server._websocket_origin_allowed(websocket):
                await websocket.close(
                    code=1008, reason="Terminal authorization failed."
                )
                return
            # The token and origin are valid, so complete the handshake before
            # closing to let the browser receive this diagnostic reason.
            await websocket.accept()
            await websocket.close(code=1008, reason="Invalid terminal request.")
            return
        await _serve_terminal(
            websocket,
            token,
            lambda: store.get_poc_terminal_candidate(run_id, vuln_id),
            missing_reason="PoC terminal target not found.",
        )

    @app.websocket("/ws/disclosure-terminal")
    async def disclosure_terminal(
        websocket: WebSocket,
        project: str = Query(
            min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._-]+$"
        ),
        dedupe_key: str = Query(
            min_length=71, max_length=71, pattern=_DEDUPE_KEY_PATTERN
        ),
        token: str = Query(default="", max_length=128),
    ) -> None:
        await _serve_terminal(
            websocket,
            token,
            lambda: store.get_disclosed_terminal_candidate(project, dedupe_key),
            missing_reason="Disclosure terminal target not found.",
        )
