import asyncio
import re
import aiohttp
from typing import Optional, Dict

# Strategies
from .sources.xbuding import XBudingSource
from .sources.ippure import IPPureSource
from .sources.browser import BrowserSource, BrowserUnavailableError
from .sources.base import (failure, request_failure, NODE_TIMEOUT, REQUEST_ATTEMPTS,
                           RETRY_DELAY, BROWSER_ATTEMPT_TIMEOUT, BROWSER_NODE_TIMEOUT)

class IPChecker:
    def __init__(self, headless=True, resolver=None):
        self._headless = headless
        
        # Components
        self.xbuding = XBudingSource(resolver=resolver)
        self.ippure = IPPureSource(resolver=resolver)
        self.browser_source = BrowserSource(headless=headless)
        
        self.cache = {} # Map IP -> Result Dict

    def clear_cache(self):
        """Clears the IP result cache."""
        self.cache.clear()
        print("[IPChecker] Cache cleared.")

    @property
    def headless(self):
        return self._headless

    @headless.setter
    def headless(self, value):
        self._headless = value
        self.browser_source.headless = value

    async def start(self):
        await self.browser_source.start()

    async def stop(self):
        await self.browser_source.stop()

    async def get_simple_ip(self, proxy=None):
        """Fast IPv4 check for caching."""
        urls = ["http://api.ipify.org", "http://v4.ident.me"]
        for url in urls:
            try:
                # User modified timeout to 3s
                timeout = aiohttp.ClientTimeout(total=3)
                async with aiohttp.ClientSession(timeout=timeout) as session:
                    async with session.get(url, proxy=proxy) as resp:
                        if resp.status == 200:
                            ip = (await resp.text()).strip()
                            if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip):
                                return ip
            except Exception:
                continue
        return None

    # --- Main Interface ---

    async def _with_retry(self, name, operation):
        """Apply the same bounded retry rule to every node and selected source."""
        for attempt in range(1, REQUEST_ATTEMPTS + 1):
            try:
                result = await operation()
            except BrowserUnavailableError:
                raise
            except Exception as error:
                result = request_failure(name, error)
            if not result:
                result = failure(name, "检测源未返回数据")
            result = {**result, "attempts": attempt}
            if not result.get("error") or not result.get("retryable") or attempt == REQUEST_ATTEMPTS:
                if result.get("error") and attempt > 1:
                    result["error"] += f"；已按相同条件尝试 {attempt} 次"
                return result
            await asyncio.sleep(RETRY_DELAY)

    async def check_browser(self, url="https://ippure.com/", proxy=None, timeout=BROWSER_NODE_TIMEOUT*1000):
        # Read this page's own IP; a separate IPv4 lookup can refer to a different exit.
        async def once():
            try:
                return await asyncio.wait_for(self.browser_source.check(proxy), BROWSER_ATTEMPT_TIMEOUT)
            except asyncio.TimeoutError:
                return failure('ippure',f'网页单次检测超时 {BROWSER_ATTEMPT_TIMEOUT} 秒',kind='timeout',retryable=True)
        try:
            return await asyncio.wait_for(self._with_retry('ippure',once),timeout=timeout/1000)
        except asyncio.TimeoutError:
            return failure('ippure',f'网页检测超过 {timeout/1000:g} 秒，未取得有效评分',kind='timeout')

    async def check_fast(self, proxy=None, source="xbuding", fallback=True):
        """Parallel sources for ONE fixed node; never parallelize selector changes."""
        try:
            return await asyncio.wait_for(self._check_fast_impl(proxy, source, fallback), timeout=NODE_TIMEOUT)
        except asyncio.TimeoutError:
            return failure("timeout", f"该节点检测超过 {NODE_TIMEOUT} 秒，已取消全部检测请求", kind="timeout")

    async def _check_fast_impl(self, proxy=None, source="xbuding", fallback=True):
        sources = {"xbuding": self.xbuding, "ippure": self.ippure}
        if source not in sources:
            return failure("failed", f"不支持的检测源：{source}")
        names = [source]
        if fallback:
            names.append("ippure" if source == "xbuding" else "xbuding")

        async def run(name):
            return await self._with_retry(name,lambda: sources[name].check(proxy))

        # A slow backup must not turn a successful primary into a total timeout.
        # Cancel and drain unused requests before the caller switches the next node.
        tasks = [asyncio.create_task(run(name)) for name in names]
        def valid(result):
            return not result.get("error") and result.get("pure_score") not in (None, "", "❓")
        try:
            primary = await tasks[0]
            if not valid(primary) and len(tasks) > 1:
                await tasks[1]
        finally:
            for task in tasks:
                if not task.done():task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        results = [
            {"ip":"❓","pure_score":"❓","error":"首选已有有效评分，已取消备用查询","attempts":0,"cancelled":True}
            if task.cancelled() else task.result() for task in tasks
        ]
        details = {name: {k: r.get(k) for k in ("ip", "pure_score", "error", "attempts", "error_kind")} for name, r in zip(names, results)}
        for result in results:
            if valid(result):
                return {**result, "source_details": details}
        message = "；".join(f"{name}: {r.get('error') or '没有有效评分'}" for name, r in zip(names, results))
        kinds={r.get('error_kind') for r in results if r.get('error_kind')}
        result = failure("failed", message,kind=next(iter(kinds)) if len(kinds)==1 else 'source')
        result["source_details"] = details
        result["ip"] = next((r["ip"] for r in results if r.get("ip") not in (None, "", "", "❓")), "❓")
        return result
