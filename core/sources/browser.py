from .base import BaseCheckSource, failure, REQUEST_TIMEOUT
from playwright.async_api import async_playwright, TimeoutError as BrowserWaitTimeout
import re
import asyncio
import ipaddress
import os
from pathlib import Path
from typing import Dict, Optional

class BrowserUnavailableError(RuntimeError):
    pass

class BrowserSource(BaseCheckSource):
    def __init__(self, headless=True):
        self.headless = headless
        self.playwright = None
        self.browser = None
        self._manager = None

    async def start(self):
        if self.browser and self.browser.is_connected():
            return
        await self.stop()
        try:
            self._manager = async_playwright()
            self.playwright = await asyncio.wait_for(self._manager.start(),10)
            options={"headless":self.headless,"chromium_sandbox":True,"timeout":15000}
            channel=self.installed_channel()
            if channel:
                options['channel']=channel
            elif not Path(self.playwright.chromium.executable_path).is_file():
                raise BrowserUnavailableError('未找到可用浏览器；请使用极速模式，或使用本机 Chrome/Edge。')
            self.browser = await self.playwright.chromium.launch(**options)
        except BaseException as error:
            await self.stop()
            if not isinstance(error,Exception):raise
            if isinstance(error,BrowserUnavailableError):raise
            detail=str(error) or ('初始化超时' if isinstance(error,asyncio.TimeoutError) else type(error).__name__)
            raise BrowserUnavailableError(f'浏览器检测未能启动：{detail}') from error

    @staticmethod
    def installed_channel():
        roots=[os.environ.get('PROGRAMFILES',r'C:\Program Files'),os.environ.get('PROGRAMFILES(X86)',r'C:\Program Files (x86)'),os.environ.get('LOCALAPPDATA','')]
        for channel,relative in [('chrome','Google/Chrome/Application/chrome.exe'),('msedge','Microsoft/Edge/Application/msedge.exe')]:
            if any(root and (Path(root)/relative).is_file() for root in roots):return channel
        return None

    async def stop(self):
        browser,self.browser=self.browser,None
        playwright,self.playwright=self.playwright,None
        manager,self._manager=self._manager,None
        try:
            if browser:await asyncio.wait_for(browser.close(),3)
        except Exception:
            pass
        finally:
            try:
                if manager:await asyncio.wait_for(manager.__aexit__(None,None,None),3)
                elif playwright:await asyncio.wait_for(playwright.stop(),3)
            except Exception:pass



    async def check(self, proxy: Optional[str] = None) -> Dict:
        await self.start()
            
        context_args = {
             "locale": "zh-CN"
        }
        if proxy:
            # Playwright proxy format: { "server": "http://127.0.0.1:7890" }
            # Incoming proxy arg is likely "http://127.0.0.1:7890"
            context_args["proxy"] = {"server": proxy}
            
        context=None
        try:
            context = await self.browser.new_context(**context_args)
            await context.route("**/*", lambda route: route.abort()
                if route.request.resource_type in ["image", "media", "font"] else route.continue_())
            page = await context.new_page()
        except Exception as error:
            if context:
                try:await context.close()
                except Exception:pass
            await self.stop()
            raise BrowserUnavailableError(f'浏览器页面初始化失败：{error}') from error
        
        result = {
            "pure_emoji": "❓", "bot_emoji": "❓", "ip_attr": "❓", "ip_src": "❓",
            "pure_score": "❓", "bot_score": "❓", "full_string": "", "ip": "❓", "error": None, "source": "ippure"
        }

        try:
            await page.goto("https://ippure.com/", wait_until="domcontentloaded", timeout=REQUEST_TIMEOUT*1000)
            try:
                await page.wait_for_selector("text=人机流量比", timeout=10000)
            except BrowserWaitTimeout: pass
            
            await page.wait_for_timeout(2000)
            text = await page.inner_text("body")

            # 1. IPPure Score
            score_match = re.search(r"IPPure\s*(?:系数|Coefficient|Score).*?(\d+(?:\.\d+)?\s*%)", text, re.DOTALL|re.IGNORECASE)
            if score_match:
                result["pure_score"] = score_match.group(1)
                result["pure_emoji"] = self.get_emoji(result["pure_score"])

            # 2. Bot Ratio
            bot_match = re.search(r"bot\s*(\d+(\.\d+)?)%", text, re.IGNORECASE)
            if bot_match:
                val = bot_match.group(1)+'%'
                result["bot_score"] = val
                result["bot_emoji"] = self.get_emoji(val)

            # 3. Attributes
            attr_match = re.search(r"IP属性\s*\n\s*(.+)", text)
            if not attr_match: attr_match = re.search(r"IP属性\s*(.+)", text)
            if attr_match:
                raw = attr_match.group(1).strip()
                result["ip_attr"] = re.sub(r"IP$", "", raw)

            # 4. Source
            src_match = re.search(r"IP来源\s*\n\s*(.+)", text)
            if not src_match: src_match = re.search(r"IP来源\s*(.+)", text)
            if src_match:
                raw = src_match.group(1).strip()
                result["ip_src"] = re.sub(r"IP$", "", raw)

            # 5. Fallback IP
            if result["ip"] == "❓":
                ip_match = re.search(r"(?:My\s*IP|当前\s*IP|^IP)\s*[:：]?\s*([0-9a-fA-F:.]+)",text,re.MULTILINE|re.IGNORECASE)
                if ip_match:
                    try:result['ip']=str(ipaddress.ip_address(ip_match.group(1)))
                    except ValueError:pass
            if result['pure_score']=='❓' or result['ip']=='❓':
                return failure('ippure','网页没有返回有效出口 IP 或风险评分，未计为成功',kind='parse')
            if ipaddress.ip_address(result['ip']).version!=4:
                return {**failure('ippure','网页当前返回 IPv6，未取得可比较的 IPv4 风险评分',kind='ipv6'),'ip':result['ip']}
            score=float(result['pure_score'].replace('%','').strip())
            if not 0<=score<=100:return failure('ippure','网页返回的风险评分无效',kind='parse')
            result['score']=score

            # String
            attr = result["ip_attr"] if result["ip_attr"] != "❓" else ""
            src = result["ip_src"] if result["ip_src"] != "❓" else ""
            info = f"{attr}|{src}".strip()
            if info == "|" or not info: info = "未知"
            
            result["full_string"] = f"【{result['pure_emoji']}{result['bot_emoji']} {info}】"

        except Exception as e:
            timed_out=isinstance(e,(BrowserWaitTimeout,asyncio.TimeoutError)) or 'ERR_TIMED_OUT' in str(e)
            connection=any(code in str(e) for code in (
                'ERR_CONNECTION_CLOSED','ERR_CONNECTION_RESET','ERR_CONNECTION_ABORTED',
                'ERR_CONNECTION_REFUSED','ERR_EMPTY_RESPONSE','ERR_TIMED_OUT',
                'ERR_PROXY_CONNECTION_FAILED','ERR_TUNNEL_CONNECTION_FAILED'))
            return failure('ippure',str(e) or type(e).__name__,
                kind='timeout' if timed_out else 'connection' if connection else 'browser',
                retryable=timed_out or connection)
        finally:
            for resource in (page,context):
                try:await asyncio.wait_for(resource.close(),3)
                except Exception:pass
            
        return result
