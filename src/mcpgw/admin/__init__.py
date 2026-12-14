"""Read-only Admin REST API, control run-token endpoint, healthz, and UI dashboard."""

from mcpgw.admin.api import build_admin_routes
from mcpgw.admin.dashboard import render_admin_dashboard_html

__all__ = ["build_admin_routes", "render_admin_dashboard_html"]
