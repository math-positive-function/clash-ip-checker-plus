"""Explicit-IP risk lookup; only exit discovery traverses the tested node."""
import asyncio
import ipaddress
import math
from urllib.parse import quote, quote_plus

from curl_cffi.requests import AsyncSession
from curl_cffi import CurlOpt
from curl_cffi.curl import lib

from .base import BaseCheckSource, REQUEST_TIMEOUT, exit_ipv4, failure, request_failure

URL = "https://proxycheck.io/v3/"
API_VERSION = "24-June-2026"


class ProxyCheckLookup:
    """One stable query origin and a coalescing cache shared by a batch's workers."""
    def __init__(self, api_key="", resolver=None):
        self.api_key = str(api_key or "").strip()
        self.resolver = resolver
        self.clear()

    def clear(self):
        self.cache = {}
        self.locks = {}
        self.blocked = None
        self.api_address = None
        self.dns_lock = asyncio.Lock()

    def _redact(self, message):
        text = str(message)
        if self.api_key:
            for secret in (self.api_key, quote(self.api_key, safe=""), quote_plus(self.api_key)):
                text = text.replace(secret, "[已隐藏密钥]")
        return text[:220]

    def _parse(self, response, ip):
        status = response.status_code
        if status in (401, 403, 429):
            return failure("proxycheck", f"ProxyCheck HTTP {status}：密钥、访问权限或额度受限；本轮停止查询该源，请检查额度或填写自己的 API 密钥", kind="quota")
        if status != 200:
            return failure("proxycheck", f"ProxyCheck HTTP {status}", retryable=status in (502, 503, 504))
        try:
            data = response.json()
            if not isinstance(data, dict):
                raise ValueError("响应不是对象")
            if data.get("status") not in ("ok", "warning"):
                denied = data.get("status") == "denied"
                message = self._redact(data.get("message") or data.get("error") or data.get("status") or "没有状态")
                return failure("proxycheck", f"ProxyCheck 未返回评分：{message}", kind="quota" if denied else "source")
            record = data.get(ip)
            if not isinstance(record, dict):
                raise ValueError("响应缺少所查询出口 IP 的记录")
            detections = record.get("detections")
            if not isinstance(detections, dict):
                raise ValueError("响应缺少 detections")
            # Confidence and device_estimate are separate metrics, never risk substitutes.
            score = detections.get("risk")
            if isinstance(score, bool) or not isinstance(score, (int, float)) or not math.isfinite(score) or not 0 <= score <= 100:
                raise ValueError("没有有效的 detections.risk，不能当作 0 分")
            network = record.get("network") or {}
            network_type = str(network.get("type") or "").lower() if isinstance(network, dict) else ""
            attr = "机房" if detections.get("hosting") is True or network_type == "hosting" else "住宅" if network_type == "residential" else "未知"
            return {
                "source": "proxycheck", "ip": ip, "score": score, "pure_score": f"{score:g}",
                "shared_users": "N/A", "ip_attr": attr, "ip_src": "未知", "error": None,
                "warning": self._redact(data.get("message") or "ProxyCheck 返回 warning 状态") if data.get("status") == "warning" else "",
            }
        except Exception as error:
            return failure("proxycheck", f"ProxyCheck 数据无效：{self._redact(error)}", kind="parse")

    async def _request(self, ip):
        params = {"ver": API_VERSION, "tag": "0"}
        if self.api_key:
            params["key"] = self.api_key
        mapping = None
        if self.resolver:
            try:
                async with self.dns_lock:
                    if not self.api_address:
                        address = ipaddress.ip_address(await self.resolver('proxycheck.io'))
                        if address.version != 4 or not address.is_global:
                            raise ValueError('没有有效的公网 IPv4')
                        self.api_address = str(address)
                mapping = BaseCheckSource._mapping('proxycheck.io', self.api_address)
            except Exception as error:
                return failure('proxycheck', f'ProxyCheck IPv4 入口解析失败：{self._redact(error)}', kind='dns')
        try:
            # Do not send the API key through the node being measured or inherit proxy env vars.
            options = {CurlOpt.CONNECT_TO: mapping} if mapping is not None else {}
            async with AsyncSession(impersonate="chrome", timeout=REQUEST_TIMEOUT, trust_env=False, curl_options=options) as session:
                response = await session.get(URL + ip, params=params, allow_redirects=False)
                return self._parse(response, ip)
        except Exception as error:
            # Curl exception URLs can include query credentials; redact before truncation.
            safe_error = RuntimeError(self._redact(error))
            safe_error.code = getattr(error, "code", None)
            return request_failure("proxycheck", safe_error)
        finally:
            if mapping is not None:
                lib.curl_slist_free_all(mapping)

    async def get(self, ip):
        address = ipaddress.ip_address(ip)
        if address.version != 4 or not address.is_global:
            return failure("proxycheck", "没有有效的公网出口 IPv4", kind="parse")
        ip = str(address)
        async with self.locks.setdefault(ip, asyncio.Lock()):
            if ip in self.cache:
                return dict(self.cache[ip])
            if self.blocked:
                return {**self.blocked, "ip": ip}
            result = {**await self._request(ip), "ip": ip}
            if not result.get("error"):
                self.cache[ip] = dict(result)
            elif result.get("error_kind") == "quota":
                self.blocked = dict(result)
            return result


class ProxyCheckSource(BaseCheckSource):
    def __init__(self, lookup=None):
        super().__init__()
        self.lookup = lookup if lookup is not None else ProxyCheckLookup()

    async def check(self, proxy=None):
        ip = await exit_ipv4(proxy)
        if not ip:
            return failure("proxycheck", "无法经过该节点取得公网出口 IPv4，未查询风控；不会使用本机 IP 代替", kind="connection", retryable=True)
        result = await self.lookup.get(ip)
        if result.get("error"):
            return result
        emoji = self.get_emoji(result["pure_score"])
        return {**result, "pure_emoji": emoji, "shared_emoji": "",
                "full_string": f"【{emoji} {result['ip_attr']}】"}
