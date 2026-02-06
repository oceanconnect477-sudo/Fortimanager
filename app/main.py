from __future__ import annotations

import asyncio
import csv
import datetime as dt
import io
import json
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import BackgroundTasks, FastAPI, File, HTTPException, UploadFile
from fastapi.responses import HTMLResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.requests import Request

from . import db
from .engine import (
    classify_run_status,
    execute_device,
    plan_device,
    preflight_rtt,
    serialize_plan,
)
from .utils import Status

app = FastAPI(title="FortiGate Mass Deployment MVP")
app.mount("/static", StaticFiles(directory="app/static"), name="static")

templates = Jinja2Templates(directory="app/templates")

RUN_RETRY_INTERVAL = 600
BATCH_SIZE = 5
BACKUP_DIR = Path("backups")
BACKUP_DIR.mkdir(exist_ok=True)


@app.on_event("startup")
async def startup() -> None:
    db.init_db()
    seed_template()


def seed_template() -> None:
    existing = db.fetch_one("SELECT id FROM templates WHERE name=? AND version=?", ("COMMON_ALLOW_INTERNAL_TO_DST", 1))
    if existing:
        return
    sample = {
        "name": "COMMON_ALLOW_INTERNAL_TO_DST",
        "version": 1,
        "managed_addresses": [
            {"name": "LAN_1921681", "type": "ipmask", "subnet": "192.168.1.0/24"},
            {"name": "LAN_1921688", "type": "ipmask", "subnet": "192.168.8.0/24"},
            {"name": "DST_WHITELIST", "type": "ipmask", "subnet": "10.10.10.0/24"},
        ],
        "managed_addr_groups": [
            {"name": "SRC_LAN_1_GRP", "members": ["LAN_1921681"]},
            {"name": "SRC_LAN_8_GRP", "members": ["LAN_1921688"]},
        ],
        "managed_services": [],
        "reference_objects": [],
        "reference_services": [{"name": "HTTPS"}],
        "policy": {
            "name": "ALLOW_INTERNAL_TO_DST_HTTPS",
            "action": "accept",
            "schedule": "always",
            "service": ["HTTPS"],
            "nat": "enable",
            "logtraffic": "all",
            "dstaddr": "DST_WHITELIST",
        },
    }
    db.execute(
        "INSERT INTO templates (name, version, content_json, created_at) VALUES (?, ?, ?, ?)",
        (sample["name"], sample["version"], db.json_dumps(sample), dt.datetime.utcnow().isoformat()),
    )


@app.get("/", response_class=HTMLResponse)
async def index(request: Request) -> HTMLResponse:
    return templates.TemplateResponse("index.html", {"request": request})


@app.get("/api/devices")
async def list_devices() -> List[Dict[str, Any]]:
    return db.fetch_all("SELECT * FROM inventory")


@app.post("/api/devices")
async def add_device(payload: Dict[str, Any]) -> Dict[str, Any]:
    device_id = db.execute(
        """
        INSERT INTO inventory (device_name, host, port, username, password_or_token, auth_type, tags)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            payload["device_name"],
            payload["host"],
            int(payload.get("port", 443)),
            payload["username"],
            payload["password_or_token"],
            payload["auth_type"],
            payload.get("tags"),
        ),
    )
    return {"id": device_id}


@app.post("/api/devices/import")
async def import_devices(file: UploadFile = File(...)) -> Dict[str, Any]:
    content = await file.read()
    reader = csv.DictReader(io.StringIO(content.decode("utf-8")))
    count = 0
    for row in reader:
        if not row.get("device_name"):
            continue
        db.execute(
            """
            INSERT INTO inventory (device_name, host, port, username, password_or_token, auth_type, tags)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                row["device_name"],
                row["host"],
                int(row.get("port", 443)),
                row["username"],
                row["password_or_token"],
                row["auth_type"],
                row.get("tags"),
            ),
        )
        count += 1
    return {"imported": count}


@app.get("/api/templates")
async def list_templates() -> List[Dict[str, Any]]:
    templates_list = db.fetch_all("SELECT * FROM templates ORDER BY created_at DESC")
    for template in templates_list:
        template["content_json"] = json.loads(template["content_json"])
    return templates_list


@app.post("/api/templates")
async def create_template(payload: Dict[str, Any]) -> Dict[str, Any]:
    template_id = db.execute(
        "INSERT INTO templates (name, version, content_json, created_at) VALUES (?, ?, ?, ?)",
        (payload["name"], payload["version"], db.json_dumps(payload), dt.datetime.utcnow().isoformat()),
    )
    return {"id": template_id}


@app.get("/api/overrides/{device_id}")
async def get_override(device_id: int) -> Dict[str, Any]:
    override = db.fetch_one("SELECT * FROM overrides WHERE device_id=?", (device_id,))
    return override or {}


@app.post("/api/overrides/{device_id}")
async def save_override(device_id: int, payload: Dict[str, Any]) -> Dict[str, Any]:
    db.upsert_override(device_id, payload.get("srcintf"), payload.get("dstintf"), payload.get("srcaddr"), dt.datetime.utcnow().isoformat())
    return {"status": "saved"}


@app.post("/api/plan")
async def plan(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
    template = _get_template(payload["template_id"])
    device_ids = payload.get("device_ids")
    devices = _get_devices(device_ids)
    plans: List[Dict[str, Any]] = []
    for device in devices:
        overrides = db.fetch_one("SELECT * FROM overrides WHERE device_id=?", (device["id"],))
        result = await plan_device(device, template, overrides)
        plans.append(serialize_plan(result))
    return plans


@app.post("/api/run")
async def run(payload: Dict[str, Any], background_tasks: BackgroundTasks) -> Dict[str, Any]:
    template = _get_template(payload["template_id"])
    device_ids = payload.get("device_ids")
    devices = _get_devices(device_ids)
    run_id = db.execute(
        "INSERT INTO runs (template_id, status, created_at, updated_at, totals_json) VALUES (?, ?, ?, ?, ?)",
        (template["id"], "RUNNING", dt.datetime.utcnow().isoformat(), dt.datetime.utcnow().isoformat(), db.json_dumps({})),
    )
    for device in devices:
        db.execute(
            "INSERT INTO run_devices (run_id, device_id, status, reason, result_json, logs, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (run_id, device["id"], Status.POSTPONED, None, None, None, dt.datetime.utcnow().isoformat()),
        )
    background_tasks.add_task(run_deployment, run_id, template, devices)
    return {"run_id": run_id}


@app.get("/api/runs")
async def list_runs() -> List[Dict[str, Any]]:
    runs = db.fetch_all("SELECT * FROM runs ORDER BY created_at DESC")
    for run in runs:
        run["totals_json"] = json.loads(run["totals_json"])
    return runs


@app.get("/api/runs/{run_id}")
async def get_run(run_id: int) -> Dict[str, Any]:
    run = db.fetch_one("SELECT * FROM runs WHERE id=?", (run_id,))
    if not run:
        raise HTTPException(status_code=404, detail="run not found")
    devices = db.fetch_all("SELECT * FROM run_devices WHERE run_id=?", (run_id,))
    run["totals_json"] = json.loads(run["totals_json"])
    for device in devices:
        if device["result_json"]:
            device["result_json"] = json.loads(device["result_json"])
    return {"run": run, "devices": devices}


@app.get("/api/runs/{run_id}/download")
async def download_logs(run_id: int) -> Response:
    devices = db.fetch_all("SELECT * FROM run_devices WHERE run_id=?", (run_id,))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zipf:
        for device in devices:
            name = f"device_{device['device_id']}.log"
            zipf.writestr(name, device.get("logs") or "")
    archive.seek(0)
    return StreamingResponse(archive, media_type="application/zip", headers={"Content-Disposition": f"attachment; filename=run_{run_id}_logs.zip"})


def _get_template(template_id: int) -> Dict[str, Any]:
    record = db.fetch_one("SELECT * FROM templates WHERE id=?", (template_id,))
    if not record:
        raise HTTPException(status_code=404, detail="template not found")
    record["content_json"] = json.loads(record["content_json"])
    return record


def _get_devices(device_ids: Optional[List[int]]) -> List[Dict[str, Any]]:
    if device_ids:
        placeholder = ",".join("?" for _ in device_ids)
        return db.fetch_all(f"SELECT * FROM inventory WHERE id IN ({placeholder})", device_ids)
    return db.fetch_all("SELECT * FROM inventory")


async def run_deployment(run_id: int, template_record: Dict[str, Any], devices: List[Dict[str, Any]]) -> None:
    template = template_record["content_json"]
    pending = devices
    attempt = 0
    while pending:
        attempt += 1
        batch_results: List[Dict[str, Any]] = []
        batches = [pending[i : i + BATCH_SIZE] for i in range(0, len(pending), BATCH_SIZE)]
        pending = []
        for batch in batches:
            preflight = await _preflight_batch(batch)
            if preflight.get("status") == Status.POSTPONED:
                for device in batch:
                    _update_device_status(run_id, device["id"], Status.POSTPONED, preflight.get("reason"))
                pending.extend(batch)
                continue
            results = await _execute_batch(run_id, template, batch)
            batch_results.extend(results)

        totals = _tally_run_statuses(run_id)
        db.execute(
            "UPDATE runs SET status=?, updated_at=?, totals_json=? WHERE id=?",
            ("RUNNING", dt.datetime.utcnow().isoformat(), db.json_dumps(totals), run_id),
        )

        failed = [result for result in batch_results if result.get("status") in {Status.FAILED}]
        pending.extend([device for device in devices if device["id"] in {r["device_id"] for r in failed}])

        if pending:
            await asyncio.sleep(RUN_RETRY_INTERVAL)
        else:
            break

    db.execute(
        "UPDATE runs SET status=?, updated_at=? WHERE id=?",
        ("COMPLETED", dt.datetime.utcnow().isoformat(), run_id),
    )


def _tally_run_statuses(run_id: int) -> Dict[str, int]:
    rows = db.fetch_all("SELECT status FROM run_devices WHERE run_id=?", (run_id,))
    results = [{"status": row["status"]} for row in rows]
    return classify_run_status(results)


def _update_device_status(run_id: int, device_id: int, status: str, reason: Optional[str], result: Optional[Dict[str, Any]] = None, logs: Optional[List[str]] = None) -> None:
    db.execute(
        "UPDATE run_devices SET status=?, reason=?, result_json=?, logs=?, updated_at=? WHERE run_id=? AND device_id=?",
        (
            status,
            reason,
            db.json_dumps(result) if result else None,
            "\n".join(logs or []),
            dt.datetime.utcnow().isoformat(),
            run_id,
            device_id,
        ),
    )


async def _preflight_batch(batch: List[Dict[str, Any]]) -> Dict[str, Any]:
    rtts = []
    for device in batch:
        try:
            rtt = await preflight_rtt(device)
            rtts.append(rtt)
        except Exception as exc:  # noqa: BLE001
            return {"status": Status.POSTPONED, "reason": f"preflight failed: {exc}"}
    if any(rtt > 2000 for rtt in rtts):
        return {"status": Status.POSTPONED, "reason": "RTT > 2000ms, batch postponed"}
    if any(1500 < rtt <= 2000 for rtt in rtts):
        return {"status": Status.POSTPONED, "reason": "RTT > 1500ms, batch postponed"}
    return {"status": Status.READY}


async def _execute_batch(run_id: int, template: Dict[str, Any], batch: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    semaphore = asyncio.Semaphore(BATCH_SIZE)

    async def _run_device(device: Dict[str, Any]) -> Dict[str, Any]:
        overrides = db.fetch_one("SELECT * FROM overrides WHERE device_id=?", (device["id"],))
        async with semaphore:
            try:
                result = await execute_device(device, template, overrides)
                _update_device_status(run_id=run_id, device_id=device["id"], status=result.get("status"), reason=result.get("reason"), result=result, logs=result.get("logs"))
                return result
            except Exception as exc:  # noqa: BLE001
                result = {"device_id": device["id"], "status": Status.FAILED, "reason": str(exc), "logs": [str(exc)]}
                _update_device_status(run_id=run_id, device_id=device["id"], status=result.get("status"), reason=result.get("reason"), result=result, logs=result.get("logs"))
                return result

    return await asyncio.gather(*[_run_device(device) for device in batch])
