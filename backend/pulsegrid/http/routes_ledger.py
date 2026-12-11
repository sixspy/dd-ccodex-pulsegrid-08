"""遥测册、隔离廊、链路窗。"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request

from pulsegrid.http.deps import get_principal
from pulsegrid.pipeline import duty_meter
from pulsegrid.security.hmac_session import Principal

router = APIRouter()


@router.get("/telemetry")
def telemetry(
    request: Request,
    bay: str = "",
    limit: int = Query(default=200, ge=1, le=500),
    principal: Principal = Depends(get_principal),
) -> dict:
    del principal
    return {"rows": request.app.state.store.list_telemetry(limit=limit, bay=bay.strip())}


@router.get("/quarantine")
def quarantine(
    request: Request,
    limit: int = Query(default=200, ge=1, le=500),
    principal: Principal = Depends(get_principal),
) -> dict:
    del principal
    return {"rows": request.app.state.store.list_quarantine(limit=limit)}


@router.get("/link-board")
def link_board(request: Request, principal: Principal = Depends(get_principal)) -> dict:
    del principal
    return {"rows": request.app.state.store.list_link_board()}


@router.get("/duty")
def duty(request: Request, principal: Principal = Depends(get_principal)) -> dict:
    """当班内存表。风暴压测期间调度端按同一口径核内存上限。"""
    del principal
    limit = request.app.state.settings.memory_limit_mb
    return duty_meter.snapshot(limit)


@router.get("/quarantine-summary")
def quarantine_summary(request: Request, principal: Principal = Depends(get_principal)) -> dict:
    """隔离廊半截留证计数，与遥测册点数分开核算。"""
    del principal
    return request.app.state.store.quarantine_summary()

