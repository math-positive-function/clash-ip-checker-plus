from fastapi import APIRouter, HTTPException
from fastapi.responses import JSONResponse, StreamingResponse, FileResponse
from ruamel.yaml import YAML, YAMLError
import asyncio
import uuid
import json
import copy
import io
import os
import datetime
import hashlib
import re
from urllib.parse import quote
from pathlib import Path
from core.offline_export import make_extension, checked_config, profile_name, result_name
from core.selection_check import filter_nodes, validate_selection
from core.parallel_runtime import ParallelRuntime
from core.parallel_batch import run_parallel, recheck_parallel, node_result
from core.sources.browser import BrowserUnavailableError
from core.sources.proxycheck import ProxyCheckLookup
from typing import Dict, List, Any, Optional
from core.result_summary import result_group, summarize, measurement_policy

# Local imports
from state import state
from schemas import StartRequest, UpdateNodeRequest, ExportRequest, RecheckRequest
from core.clash_api import ClashController

router = APIRouter(prefix="/api")
yaml = YAML()
yaml.preserve_quotes = True
EXPORTS_DIR=Path(__file__).resolve().parents[1]/'exports'

# --- Helper Function to run check in background ---
async def _run_check(proxies: List[Dict], config: Dict):
    if config.get("execution_mode", "parallel") == "parallel":
        return await run_parallel(state, proxies, config)
    return await _run_serial_check(proxies, config)

async def _run_serial_check(proxies: List[Dict], config: Dict):
    """Background task: check all nodes using Clash API"""
    # Get config values
    api_url = config.get("clash_api_url", "http://127.0.0.1:9097")
    api_secret = config.get("clash_api_secret", "")
    selector = config.get("selector_name", "GLOBAL")
    fast_mode = config.get("fast_mode", True)
    source = config.get("source", "ippure")
    fallback = config.get("fallback", True)
    headless = config.get("headless", True)
    
    # Update checker headless setting dynamically
    state.checker.headless = headless
    if fast_mode and source == 'proxycheck':
        state.checker.proxycheck.lookup = ProxyCheckLookup(config.get('proxycheck_key',''))
    
    # Check if empty
    if not proxies:
        state.is_running = False
        state.events.append({"type": "complete", "total": 0})
        return
        
    state.total = len(proxies)
    
    # Initialize Clash controller
    controller = ClashController(api_url, api_secret)
    
    try:
        live_proxies = await controller.get_proxies()
        validate_selection(proxies, live_proxies, selector)
        if not fast_mode:
            await state.checker.start()
            source='ippure'
        else:
            state.checker.ippure.resolver=controller.resolve_ipv4
            state.checker.ping0.resolver=controller.resolve_ipv4
            if source == 'proxycheck':state.checker.proxycheck.lookup.resolver=controller.resolve_ipv4
        # Set Global mode for testing
        previous_mode = await controller.get_mode()
        previous_proxies = await controller.get_proxies() or {}
        previous_selected = previous_proxies.get(selector, {}).get("now")
        await controller.set_mode("global")
        
        # Get proxy port from Clash API
        port = await controller.get_running_port()
        proxy_url = f"http://127.0.0.1:{port}"
        print(f"[Web] Using Clash proxy: {proxy_url}")
        
    except Exception as e:
        state.events.append({
            "type": "error",
            "node_name": "检测初始化",
            "error": f"检测未开始: {e}"
        })
        state.is_running = False
        state.checker.clear_cache() # Clear cache on error
        state.events.append({"type": "complete", "total": 0})
        return
    
    try:
        checked_count = 0
    
        for i, proxy in enumerate(proxies):
            if not state.is_running:
                break
        
            name = proxy.get("name", f"Node {i}")
            state.current_node = name
            state.nodes[i]["status"] = "checking"
            state.events.append({"type":"node_start","node":dict(state.nodes[i])})
        
            try:
                # 1. Switch to this node via Clash API
                print(f"[Web] Switching to: {name}")
                switched = await controller.switch_proxy(selector, name)
            
                if not switched:
                    node_data = {
                        "id": i,
                        "original_name": name,
                        "name": name,
                        "ip": "❓",
                        "status": "❌ 切换失败",
                        "risk": "未检测", "type": "未检测", "native": "未检测", "source": "",
                        "error": controller.last_error or "Clash 未接受节点切换请求",
                        "proxy_config": proxy
                    }
                    state.nodes[i] = node_data
                    state.events.append({"type": "progress", "progress": checked_count + 1, "total": state.total, "node": node_data})
                    checked_count += 1
                    continue
            
                # 2. Wait for switch to take effect
                await asyncio.sleep(1)
            
                # 3. Check IP through Clash proxy
                if fast_mode:
                    result = await state.checker.check_fast(proxy_url, source=source, fallback=fallback)
                else:
                    result = await state.checker.check_browser(proxy=proxy_url)
            
                node_data = {
                    "id": i,
                    "original_name": name,
                    "name": result_name(name,result),
                    "ip": result.get("ip", "❓"),
                    "risk": result.get("pure_score", "❓"),
                    "error": result.get("error") or "",
                    "warning": result.get("warning") or "",
                    "checked_at": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
                    "bot": result.get("bot_score", "N/A"),  # For non-fast mode
                    "shared": result.get("shared_users", "N/A"),  # For fast mode
                    "type": result.get("ip_attr", "❓"),
                    "native": result.get("ip_src", "❓"),
                    "source": result.get("source", "unknown"),
                    "status": "❌ 未取得评分" if result.get("error") else "✅" if result.get("source") == source else "⚠️ 备用源",
                    "source_details": result.get("source_details", {}),
                    "proxy_config": proxy
                }
                state.nodes[i] = node_data
            
                # Push event
                checked_count += 1
                state.events.append({
                    "type": "progress",
                    "progress": checked_count,
                    "total": state.total,
                    "node": node_data
                })
            
            except BrowserUnavailableError as error:
                state.nodes[i]['status']='pending'
                state.events.append({'type':'error','node_name':'浏览器','error':str(error)})
                break
            except Exception as e:
                node_data = {
                    "id": i,
                    "original_name": name,
                    "name": name,
                    "ip": "❓",
                    "status": "❌ 失败",
                    "risk": "未检测", "type": "未检测", "native": "未检测", "source": "",
                    "error": str(e),
                    "proxy_config": proxy
                }
                state.nodes[i] = node_data
                checked_count += 1
                state.events.append({
                    "type": "error",
                    "node_name": name,
                    "node": node_data, "progress": checked_count, "total": state.total,
                    "error": str(e)
                })
        
            state.progress = checked_count
    
    finally:
        # Restore the user's mode and GLOBAL selection after this manual batch.
        if previous_selected:
            await controller.switch_proxy(selector, previous_selected)
        if previous_mode:
            await controller.set_mode(previous_mode)
        # Complete
        for node in state.nodes:
            if node.get("status") == "checking": node["status"] = "pending"
        state.is_running = False
        state.checker.clear_cache() # Clear cache on completion
        if not fast_mode:await state.checker.stop()
        state.events.append({"type": "complete", "total": len(state.nodes)})


# --- Routes ---

@router.post("/validate")
async def validate_yaml(request: StartRequest):
    """Validate YAML format"""
    try:
        data = yaml.load(request.yaml_content)
        if not data:
            return JSONResponse({"valid": False, "error": "YAML 内容为空"}, status_code=400)
        
        proxies = data.get("proxies", [])
        if not proxies:
            return JSONResponse({"valid": False, "error": "未找到 proxies 节点"}, status_code=400)
        
        return {"valid": True, "node_count": len(proxies)}
    
    except YAMLError as e:
        return JSONResponse({"valid": False, "error": f"YAML 解析错误: {str(e)}"}, status_code=400)


@router.post("/start")
async def start_check(request: StartRequest):
    """Start node checking task"""
    if state.is_running or (state.task and not state.task.done()):
        raise HTTPException(status_code=409, detail="任务正在运行中")
    
    try:
        data = yaml.load(request.yaml_content)
        proxies = data.get("proxies", [])
        
        if not proxies:
            raise HTTPException(status_code=400, detail="未找到 proxies 节点")
        
        proxies = filter_nodes(proxies, request.config)
        if not proxies:
            raise HTTPException(400, "过滤提示节点后没有可检测节点")
        if request.config.get("execution_mode", "parallel") == "parallel":
            try:
                ParallelRuntime(data, proxies, request.config)
            except ValueError as error:
                raise HTTPException(400, str(error))
        else:
            if not str(request.config.get('clash_api_secret') or '').strip():
                raise HTTPException(400,'兼容串行必须填写 Clash API 密钥，请在 Clash「设置 → 外部控制」查看')
            controller = ClashController(request.config.get("clash_api_url", "http://127.0.0.1:9097"), request.config.get("clash_api_secret", ""))
            live = await controller.get_proxies()
            try:
                validate_selection(proxies, live, request.config.get("selector_name", "GLOBAL"))
            except ValueError as error:
                raise HTTPException(400, str(error))

        # Another browser request may have started while the API preflight awaited I/O.
        if state.is_running or (state.task and not state.task.done()):
            raise HTTPException(409, "已有检测正在运行或恢复 Clash 配置")
        # Validation is complete: replace every part of the previous run atomically.
        active_proxies = proxies
        state.begin_run(data, active_proxies, request.config.get("execution_mode", "parallel"),request.config)

        # Start background task with filtered proxies
        state.task = asyncio.create_task(_run_check(active_proxies, request.config))
        
        return {"task_id": state.task_id, "total": state.total}
    
    except YAMLError as e:
        raise HTTPException(status_code=400, detail=f"YAML 解析错误: {str(e)}")


@router.get("/progress")
async def progress_stream(task_id: Optional[str] = None):
    """A stream only emits events from the run it was opened for."""
    expected_task = task_id or state.task_id
    if task_id and task_id != state.task_id:
        raise HTTPException(409, "检测轮次已更换，请刷新结果")
    async def event_generator():
        last_sent = 0
        while state.task_id == expected_task:
            while last_sent < len(state.events):
                if state.task_id != expected_task:
                    return
                event = {**state.events[last_sent], "task_id": expected_task}
                yield f"data: {json.dumps(event, ensure_ascii=False)}\n\n"
                last_sent += 1
            if not state.is_running:
                break
            await asyncio.sleep(.1)
    return StreamingResponse(event_generator(), media_type="text/event-stream", headers={"Cache-Control":"no-cache","Connection":"keep-alive"})


@router.post("/stop")
async def stop_check():
    """Stop running task"""
    if not state.is_running:
        raise HTTPException(status_code=400, detail="没有正在运行的任务")
    
    state.is_running = False
    if state.execution_mode == "parallel" and state.task and not state.task.done():
        state.task.cancel()
    for node in state.nodes:
        if node.get("status") == "checking": node["status"] = "pending"
    state.events.append({"type": "stopped"})
    return {"status": "stopped"}


@router.get("/nodes")
async def get_nodes():
    """Get all nodes"""
    return {"nodes": [{**node, "result_group": result_group(node)} for node in state.nodes], "is_running": state.is_running,
            "task_id": state.task_id, "total": state.total, "progress": state.progress, "statistics": summarize(state.nodes),
            "policy":measurement_policy(state.run_config) if state.run_config else None,
            "node_concurrency":state.run_config.get('concurrency',8) if state.execution_mode=='parallel' else 1}


@router.put("/nodes/{node_id}")
async def update_node(node_id: int, request: UpdateNodeRequest):
    """Update node name"""
    for node in state.nodes:
        if node["id"] == node_id:
            node["name"] = request.name
            return {"status": "updated", "node": node}
    
    raise HTTPException(status_code=404, detail="节点不存在")


@router.delete("/nodes/{node_id}")
async def delete_node(node_id: int):
    """Delete node"""
    for i, node in enumerate(state.nodes):
        if node["id"] == node_id:
            state.nodes.pop(i)
            return {"status": "deleted"}
    
    raise HTTPException(status_code=404, detail="节点不存在")


@router.post("/nodes/{node_id}/recheck")
async def recheck_node(node_id: int, request: RecheckRequest):
    """Recheck a specific node"""
    if state.is_running or (state.task and not state.task.done()):
        raise HTTPException(status_code=409, detail="请先停止当前的批量检测任务")
    
    # Find the node
    target_node = None
    target_index = -1
    for i, node in enumerate(state.nodes):
        if node["id"] == node_id:
            target_node = node
            target_index = i
            break
    
    if not target_node:
        raise HTTPException(status_code=404, detail="节点不存在")

    if state.run_config:
        if measurement_policy(request.config)!=measurement_policy(state.run_config):
            raise HTTPException(400,'单点重测必须沿用本轮检测规则；修改数据源或检测方式请重新开始整轮检测')
        request=request.model_copy(update={'config':copy.deepcopy(state.run_config)})
        
    if request.config.get("execution_mode", "parallel") == "parallel":
        state.task = asyncio.current_task()
        state.is_running = True
        try:
            result = await recheck_parallel(state.original_yaml, target_node["proxy_config"], request.config)
            row = node_result(node_id, target_node["proxy_config"], result, request.config.get("source", "ippure"))
            state.nodes[target_index] = row
            state.events.append({"type": "update", "node": row})
            return {"status": "success", "node": row}
        except Exception as error:
            raise HTTPException(500, str(error))
        finally:
            state.is_running = False
            state.task = None

    name = target_node["name"]
    original_name = target_node.get("original_name", name)
    
    # Get config from request
    config = request.config
    print("[Recheck] Using supplied checker configuration")
    if not config:
        print("[Warning] Received EMPTY config for recheck! This usually means frontend app.js is outdated (cached).")

    api_url = config.get("clash_api_url", "http://127.0.0.1:9097")
    api_secret = config.get("clash_api_secret", "")
    selector = config.get("selector_name", "GLOBAL")
    fast_mode = config.get("fast_mode", True)
    source = config.get("source", "ippure")
    fallback = config.get("fallback", True)
    headless = config.get("headless", True)
    
    # Update checker headless setting dynamically
    state.checker.headless = headless
    if fast_mode and source == 'proxycheck':
        state.checker.proxycheck.lookup = ProxyCheckLookup(config.get('proxycheck_key',''))
   



    if not str(api_secret or '').strip():
        raise HTTPException(400,'兼容串行必须填写 Clash API 密钥，请在 Clash「设置 → 外部控制」查看')
    controller = ClashController(api_url, api_secret)
    
    previous_mode, previous_selected = None, None
    state.task = asyncio.current_task()
    state.is_running = True
    try:
        # 1. Switch
        print(f"[Recheck] Switching to: {original_name}")
        live_proxies = await controller.get_proxies()
        validate_selection([target_node["proxy_config"]], live_proxies, selector)
        if not fast_mode:
            await state.checker.start()
            source='ippure'
        else:
            state.checker.ippure.resolver=controller.resolve_ipv4
            state.checker.ping0.resolver=controller.resolve_ipv4
            if source == 'proxycheck':state.checker.proxycheck.lookup.resolver=controller.resolve_ipv4
        previous_mode = await controller.get_mode()
        previous_proxies = await controller.get_proxies() or {}
        previous_selected = previous_proxies.get(selector, {}).get("now")
        await controller.set_mode("global")
        switched = await controller.switch_proxy(selector, original_name)
        
        if not switched:
             raise Exception("切换节点失败")
             
        # 2. Wait
        await asyncio.sleep(1)
 
        
        
        # 3. Check
        port = await controller.get_running_port()
        proxy_url = f"http://127.0.0.1:{port}"
        
         # 3. Check IP through Clash proxy
        if fast_mode:
            result = await state.checker.check_fast(proxy_url, source=source, fallback=fallback)
        else:
            result = await state.checker.check_browser(proxy=proxy_url)
        
        # 4. Update Node
        node_data = target_node.copy()
        node_data.update({
            "name": result_name(original_name,result),
            "ip": result.get("ip", "❓"),
            "risk": result.get("pure_score", "❓"),
                "error": result.get("error") or "",
                 "warning": result.get("warning") or "",
                "checked_at": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
            "bot": result.get("bot_score", "N/A"),
            "shared": result.get("shared_users", "N/A"),
            "type": result.get("ip_attr", "❓"),
            "native": result.get("ip_src", "❓"),
            "source": result.get("source", "unknown"),
            "status": "❌ 未取得评分" if result.get("error") else "✅" if result.get("source") == source else "⚠️ 备用源",
                "source_details": result.get("source_details", {}),
        })
        
        state.nodes[target_index] = node_data
        
        # 5. Push Event manually to trigger UI update
        event = {
            "type": "update", # New event type for single update
            "node": node_data
        }
        state.events.append(event)
        
        return {"status": "success", "node": node_data}

    except Exception as e:
        print(f"[Recheck] Error: {e}")
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        if previous_selected:
            await controller.switch_proxy(selector, previous_selected)
        if previous_mode:
            await controller.set_mode(previous_mode)
        state.is_running = False
        state.task = None
        if not fast_mode:await state.checker.stop()


@router.post("/export")
def export_yaml(request: ExportRequest):
    """Export selected nodes as YAML"""
    selected_nodes = [n for n in state.nodes if n["id"] in request.node_ids]
    
    if not selected_nodes:
        raise HTTPException(status_code=400, detail="请选择要导出的节点")
    
    try:export_data=checked_config(state.original_yaml,selected_nodes,request.risk_threshold)
    except ValueError as error:raise HTTPException(400,str(error)) from error
    
    # Generate YAML
    stream = io.StringIO()
    # FastAPI runs this synchronous route in its thread pool. Use an independent
    # serializer so concurrent exports never share the stateful YAML emitter.
    serializer = YAML()
    serializer.dump(export_data, stream)
    yaml_content = stream.getvalue()
    
    # Save to file system for URL access
    filename = 'clash_checked_'+hashlib.sha256(yaml_content.encode('utf-8')).hexdigest()[:16]+'.yaml'
    folder = EXPORTS_DIR
    folder.mkdir(exist_ok=True)
    filepath = folder / filename
    with open(filepath, "w", encoding="utf-8") as f:
        f.write(yaml_content)

    return {
        "yaml": yaml_content,
        "filename": profile_name(request.profile_name)+'.yaml',
        "profile_name": profile_name(request.profile_name),
        "risk_threshold": request.risk_threshold,
        "url": f"/api/export-file/{filename}?name={quote(profile_name(request.profile_name),safe='')}"
    }


@router.get('/export-file/{filename}')
async def export_file(filename:str,name:str='节点检测结果'):
    if not re.fullmatch(r'clash_checked_[A-Za-z0-9_-]{1,36}\.yaml',filename):
        raise HTTPException(404,'导出文件不存在')
    path=EXPORTS_DIR/filename
    if not path.is_file():raise HTTPException(404,'导出文件不存在')
    return FileResponse(path,media_type='application/yaml',filename=profile_name(name)+'.yaml',
                        headers={'Cache-Control':'no-store'})


@router.post("/export-script")
async def export_script(request: ExportRequest):
    selected=[n for n in state.nodes if n["id"] in request.node_ids]
    if not selected: raise HTTPException(400,"请选择要导出的节点")
    text=make_extension(selected,"groups",request.risk_threshold)
    filename='ippure_extension_'+hashlib.sha256(text.encode('utf-8')).hexdigest()[:16]+'.js'
    folder=EXPORTS_DIR
    folder.mkdir(exist_ok=True)
    (folder/filename).write_text(text,encoding="utf-8")
    return {"script":text,"filename":profile_name(request.profile_name)+'-离线扩展.js',"url":"/exports/"+filename,"offline":True,"risk_threshold":request.risk_threshold}
