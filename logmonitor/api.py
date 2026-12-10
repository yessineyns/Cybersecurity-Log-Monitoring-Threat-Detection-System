"""REST API (FastAPI) for the dashboard.

All endpoints are read-only GET requests that return JSON. FastAPI checks
query parameters against their declared types and limits and answers
422 Unprocessable Entity with an explanation when they are invalid.

The dashboard files in frontend/ are served from "/" by the same app, so
the browser talks to the API on the same origin (no CORS setup needed).
"""

import ipaddress
import sqlite3
from datetime import date, timedelta
from pathlib import Path
from typing import Literal, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from . import database
from .config import PROJECT_ROOT, load_config

FRONTEND_DIR = PROJECT_ROOT / "frontend"

Severity = Literal["Low", "Medium", "High", "Critical"]
Result = Literal["success", "failure", "info"]
Rule = Literal["brute_force", "invalid_user", "success_after_failures", "root_login"]
Bucket = Literal["auto", "hour", "day"]


def create_app(config=None):
    """Build the FastAPI application. Tests pass their own config."""
    config = config or load_config()
    db_path = config["database"]["path"]

    app = FastAPI(
        title="Log Monitoring & Threat Detection API",
        description="Authentication events and security alerts parsed from Linux auth logs.",
        version="1.0.0",
    )

    def get_db():
        """Open one SQLite connection per request and always close it."""
        try:
            conn = database.connect(db_path)
        except (sqlite3.Error, OSError):
            # OSError: the database folder cannot be created or opened
            raise HTTPException(status_code=503, detail="Database unavailable")
        try:
            yield conn
        finally:
            conn.close()

    @app.exception_handler(sqlite3.Error)
    def database_error(request: Request, error: sqlite3.Error):
        return JSONResponse(status_code=503, content={"detail": "Database error"})

    # --- General -------------------------------------------------------------

    @app.get("/api/health")
    def health(conn=Depends(get_db)):
        conn.execute("SELECT 1")
        return {"status": "ok"}

    @app.get("/api/stats")
    def stats(conn=Depends(get_db)):
        return database.get_stats(conn)

    # --- Events --------------------------------------------------------------

    @app.get("/api/events")
    def list_events(
        search: Optional[str] = Query(None, max_length=100, description="Part of a username or IP"),
        username: Optional[str] = Query(None, max_length=100),
        ip: Optional[str] = Query(None, max_length=45, description="Exact IPv4/IPv6 address"),
        event_type: Optional[str] = Query(None, pattern=r"^[a-z_]{1,50}$"),
        result: Optional[Result] = None,
        start: Optional[date] = Query(None, description="First day (UTC), YYYY-MM-DD"),
        end: Optional[date] = Query(None, description="Last day (UTC, inclusive), YYYY-MM-DD"),
        limit: int = Query(50, ge=1, le=500),
        offset: int = Query(0, ge=0),
        conn=Depends(get_db),
    ):
        if ip:
            ip = normalise_ip(ip)
        if start and end and start > end:
            raise HTTPException(status_code=422, detail="start must be on or before end")
        total, items = database.query_events(
            conn,
            search=search.strip() if search else None,
            username=username,
            ip=ip,
            event_type=event_type,
            result=result,
            start=f"{start.isoformat()}T00:00:00Z" if start else None,
            end=f"{(end + timedelta(days=1)).isoformat()}T00:00:00Z" if end else None,
            limit=limit,
            offset=offset,
        )
        return {"total": total, "limit": limit, "offset": offset, "items": items}

    @app.get("/api/events/{event_id}")
    def get_event(event_id: int, conn=Depends(get_db)):
        event = database.get_event(conn, event_id)
        if event is None:
            raise HTTPException(status_code=404, detail=f"Event {event_id} not found")
        return event

    @app.get("/api/event-types")
    def event_types(conn=Depends(get_db)):
        return database.list_event_types(conn)

    # --- Alerts --------------------------------------------------------------

    @app.get("/api/alerts")
    def list_alerts(
        severity: Optional[Severity] = None,
        rule: Optional[Rule] = None,
        ip: Optional[str] = Query(None, max_length=45),
        limit: int = Query(50, ge=1, le=500),
        offset: int = Query(0, ge=0),
        conn=Depends(get_db),
    ):
        if ip:
            ip = normalise_ip(ip)
        total, items = database.query_alerts(
            conn, severity=severity, rule=rule, ip=ip, limit=limit, offset=offset
        )
        return {"total": total, "limit": limit, "offset": offset, "items": items}

    @app.get("/api/alerts/{alert_id}")
    def get_alert(alert_id: int, conn=Depends(get_db)):
        alert = database.get_alert(conn, alert_id)
        if alert is None:
            raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
        return alert

    # --- Chart data ----------------------------------------------------------

    @app.get("/api/charts/failed-over-time")
    def failed_over_time(bucket: Bucket = "auto", conn=Depends(get_db)):
        used, series = database.login_activity(conn, bucket)
        return {"bucket": used, "points": [{"period": p["period"], "count": p["failed"]} for p in series]}

    @app.get("/api/charts/success-vs-failed")
    def success_vs_failed(bucket: Bucket = "auto", conn=Depends(get_db)):
        used, series = database.login_activity(conn, bucket)
        return {"bucket": used, "points": series}

    @app.get("/api/charts/severity-distribution")
    def severity_distribution(conn=Depends(get_db)):
        return database.severity_distribution(conn)

    @app.get("/api/charts/top-ips")
    def top_ips(limit: int = Query(10, ge=1, le=50), conn=Depends(get_db)):
        return database.top_ips(conn, limit)

    # --- Dashboard files (must be mounted last: "/" matches everything) -------

    if Path(FRONTEND_DIR).is_dir():
        app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")

    return app


def normalise_ip(text):
    """Validate an IP filter value, answering 422 if it is not an IP."""
    try:
        return str(ipaddress.ip_address(text.strip()))
    except ValueError:
        raise HTTPException(status_code=422, detail=f"Invalid IP address: {text!r}")
