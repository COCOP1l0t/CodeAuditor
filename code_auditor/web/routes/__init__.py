"""Modular FastAPI route registrars for the CodeAuditor Web UI."""

from __future__ import annotations

from .audit import register_audit_and_job_routes
from .cves import register_cve_and_terminal_routes
from .disclosures import register_disclosure_routes
from .history import register_history_and_planner_routes
from .reproduction import register_reproduction_routes
from .settings import register_config_and_settings_routes

__all__ = [
    "register_audit_and_job_routes",
    "register_config_and_settings_routes",
    "register_cve_and_terminal_routes",
    "register_disclosure_routes",
    "register_history_and_planner_routes",
    "register_reproduction_routes",
]
