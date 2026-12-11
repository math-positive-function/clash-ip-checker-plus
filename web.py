"""
Clash IP Checker - Web Configuration Interface
FastAPI backend with SSE progress and REST API
"""

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
import os
import sys
import asyncio
from fastapi import HTTPException

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from routers.api import router as api_router
from routers.views import router as views_router

from contextlib import asynccontextmanager
from state import state
from core.runtime_config import WEB_HOST, WEB_PORT, APP_REVISION
from core.sources.base import (REQUEST_TIMEOUT, NODE_TIMEOUT, REQUEST_ATTEMPTS, RETRY_DELAY,
                               BROWSER_ATTEMPT_TIMEOUT, BROWSER_NODE_TIMEOUT)

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    yield
    # Shutdown
    print("[Web] Shutting down, cleaning up resources...")
    if state.task and not state.task.done():
        state.task.cancel()
        await asyncio.gather(state.task, return_exceptions=True)
    await state.checker.stop()

app = FastAPI(title="Clash IP Checker", lifespan=lifespan)

# Mount supporting static files
static_dir = os.path.join(os.path.dirname(__file__), "static")
if os.path.exists(static_dir):
    app.mount("/static", StaticFiles(directory=static_dir), name="static")

# Ensure exports directory
exports_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "exports")
os.makedirs(exports_dir, exist_ok=True)
app.mount("/exports", StaticFiles(directory=exports_dir), name="exports")

# Include Routers
app.include_router(views_router)
app.include_router(api_router)

@app.get("/health")
async def health():
    runtime = state.active_runtime
    return {
        "ok": True, "purpose": "clash-ip-checker-offline", "pid": os.getpid(), "port": WEB_PORT,
        "revision": APP_REVISION, "request_timeout": REQUEST_TIMEOUT, "node_timeout": NODE_TIMEOUT,
        "request_attempts": REQUEST_ATTEMPTS, "retry_delay": RETRY_DELAY,
        "browser_attempt_timeout": BROWSER_ATTEMPT_TIMEOUT,
        "browser_node_timeout": BROWSER_NODE_TIMEOUT, "ip_policy": "ipv4",
        "busy": state.is_running or bool(state.task and not state.task.done()),
        "node_concurrency": runtime.count if runtime else 0,
        "worker_ports": [w["port"] for w in runtime.workers] if runtime else [],
        "runtime_api_port": runtime.api_port if runtime else None,
        "runtime_pid": runtime.process.pid if runtime and runtime.process else None,
    }

@app.post("/api/exit")
async def exit_app():
    if state.is_running or (state.task and not state.task.done()):
        raise HTTPException(409, "请先等待检测完成或停止检测")
    async def finish():
        await asyncio.sleep(.2)
        if "server" in globals(): server.should_exit = True
    asyncio.create_task(finish())
    return {"message":"正在退出"}

if __name__ == "__main__":
    import uvicorn
    server = uvicorn.Server(uvicorn.Config(app, host=WEB_HOST, port=WEB_PORT))
    try:
        server.run()
    except KeyboardInterrupt:
        pass
