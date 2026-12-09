import asyncio
import datetime
from .ip_checker import IPChecker
from .parallel_runtime import ParallelRuntime
from .sources.base import failure
from .sources.browser import BrowserUnavailableError
from .sources.reputation import make_reputation_lookups
from .offline_export import result_name

def node_result(index, proxy, result, primary):
    name=proxy['name']
    return {
        'id':index,'original_name':name,'name':result_name(name,result),
        'ip':result.get('ip','❓'),'risk':result.get('pure_score','❓'),
        'error':result.get('error') or '',
        'warning':result.get('warning') or '',
        'report_details':result.get('report_details',[]),
        'checked_at':datetime.datetime.now().astimezone().isoformat(timespec='seconds'),
        'bot':result.get('bot_score','N/A'),'shared':result.get('shared_users','N/A'),
        'type':result.get('ip_attr','未知'),'native':result.get('ip_src','未知'),
        'source':result.get('source','unknown'),'source_details':result.get('source_details',{}),
        'status':'❌ 未取得评分' if result.get('error') else '✅' if result.get('source')==primary else '⚠️ 备用源',
        'proxy_config':proxy,
    }

async def run_parallel(state, proxies, config):
    fast_mode=config.get('fast_mode',True)
    primary=config.get('source','ippure') if fast_mode else 'ippure'
    tasks=[]
    try:
        async with ParallelRuntime(state.original_yaml,proxies,config) as runtime:
            state.active_runtime=runtime
            lookups=make_reputation_lookups(config,resolver=runtime.controller.resolve_ipv4)
            queue=asyncio.Queue()
            for pair in enumerate(proxies):queue.put_nowait(pair)

            async def worker(entry):
                # Each worker owns both its selector and checker for the entire batch.
                checker=IPChecker(headless=config.get('headless',True),resolver=runtime.controller.resolve_ipv4,reputation_lookups=lookups)
                try:
                    if not fast_mode:
                        await checker.start()
                    while state.is_running:
                        try:index,proxy=queue.get_nowait()
                        except asyncio.QueueEmpty:return
                        state.current_node=f"并发检测：{proxy['name']}"
                        state.nodes[index]['status']='checking'
                        state.events.append({'type':'node_start','node':dict(state.nodes[index])})
                        try:
                            await runtime.select(entry,proxy['name'])
                            print(f"[Parallel #{entry['id']+1}] {proxy['name']}",flush=True)
                            if fast_mode:
                                result=await checker.check_fast(entry['proxy_url'],primary,config.get('fallback',True))
                            else:
                                result=await checker.check_browser(proxy=entry['proxy_url'])
                        except BrowserUnavailableError:
                            raise
                        except Exception as error:
                            result=failure('failed',str(error))
                        if result.get('error') and result.get('error_kind') in ('connection','timeout') and hasattr(runtime,'error_for'):
                            detail=runtime.error_for(entry)
                            if detail:result['error']+='；内核：'+detail
                        row=node_result(index,proxy,result,primary)
                        state.nodes[index]=row
                        state.progress+=1
                        state.events.append({'type':'progress','progress':state.progress,'total':len(proxies),'node':row})
                        queue.task_done()
                finally:
                    await checker.stop()

            tasks=[asyncio.create_task(worker(entry)) for entry in runtime.workers]
            try:
                await asyncio.gather(*tasks)
            finally:
                # Drain all HTTP requests before releasing or removing any worker route.
                for task in tasks:
                    if not task.done():task.cancel()
                await asyncio.gather(*tasks,return_exceptions=True)
    except Exception as error:
        print(f'[Parallel] 启动或检测失败：{type(error).__name__}',flush=True)
        state.events.append({'type':'error','node_name':'并发检测内核','error':str(error)})
    finally:
        state.active_runtime=None
        for node in state.nodes:
            if node.get('status')=='checking':node['status']='pending'
        state.is_running=False
        state.events.append({'type':'complete','total':len(state.nodes)})

async def recheck_parallel(document, proxy, config):
    async with ParallelRuntime(document,[proxy],{**config,'concurrency':1}) as runtime:
        entry=runtime.workers[0]
        await runtime.select(entry,proxy['name'])
        checker=IPChecker(headless=config.get('headless',True),resolver=runtime.controller.resolve_ipv4,reputation_lookups=make_reputation_lookups(config,resolver=runtime.controller.resolve_ipv4))
        try:
            if config.get('fast_mode',True):
                result=await checker.check_fast(entry['proxy_url'],config.get('source','ippure'),config.get('fallback',True))
            else:
                result=await checker.check_browser(proxy=entry['proxy_url'])
        finally:
            await checker.stop()
        if result.get('error') and result.get('error_kind') in ('connection','timeout'):
            detail=runtime.error_for(entry)
            if detail:result['error']+='；内核：'+detail
        return result
