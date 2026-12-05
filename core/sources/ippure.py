from .base import BaseCheckSource, REQUEST_TIMEOUT, failure, request_failure
from curl_cffi.requests import Session, AsyncSession
from curl_cffi import CurlOpt
from curl_cffi.curl import ffi, lib
import ipaddress
import math
from typing import Dict, Optional

URL = "https://my.ippure.com/v1/info"

class IPPureSource(BaseCheckSource):
    def _parse(self, response):
        if response.status_code != 200:
            return failure("ippure", f"HTTP {response.status_code}", retryable=response.status_code in (502, 503, 504))
        try:
            data = response.json()
            address = ipaddress.ip_address(data.get("ip", ""))
            score = data.get("fraudScore")
            if address.version != 4:
                return {**failure("ippure", "当前返回 IPv6，IPPure 未提供有效的 IPv4 风险评分", kind="ipv6"), "ip": str(address)}
            if isinstance(score, bool) or not isinstance(score, (int, float)) or not math.isfinite(score) or not 0 <= score <= 100:
                return {**failure("ippure", "接口没有有效 fraudScore，不能当作 0 分", kind="parse"), "ip": str(address)}
            attr = "住宅" if data.get("isResidential") is True else "机房" if data.get("isResidential") is False else "未知"
            origin = "广播" if data.get("isBroadcast") is True else "原生" if data.get("isBroadcast") is False else "未知"
            emoji = self.get_emoji(f"{score}%")
            return {
                "ip": str(address), "score": score, "pure_score": f"{score}%",
                "ip_attr": attr, "ip_src": origin, "pure_emoji": emoji, "shared_emoji": "",
                "shared_users": "N/A", "full_string": f"【{emoji} {attr}|{origin}】",
                "error": None, "source": "ippure",
            }
        except Exception as error:
            return failure("ippure", f"接口数据无效：{error}", kind="parse")

    def _check_sync(self, proxy: Optional[str] = None):
        # Compatibility for CLI callers; the web checker uses cancellable async I/O.
        mapping=None
        try:
            mapping=self._mapping('my.ippure.com',self._system_ipv4('my.ippure.com'))
            proxies = {"http": proxy, "https": proxy} if proxy else None
            with Session(proxies=proxies, curl_options={CurlOpt.CONNECT_TO:mapping}, impersonate="chrome", timeout=REQUEST_TIMEOUT, trust_env=False) as session:
                return self._parse(session.get(URL,allow_redirects=False))
        except Exception as error:
            return request_failure("ippure", error)
        finally:
            if mapping is not None:lib.curl_slist_free_all(mapping)

    async def check(self, proxy: Optional[str] = None) -> Dict:
        try:
            address=await self._ipv4('my.ippure.com')
        except Exception as error:
            return failure('ippure',f'IPPure IPv4 入口解析失败：{str(error) or type(error).__name__}',kind='dns')
        mapping=None
        try:
            mapping=self._mapping('my.ippure.com',address)
            proxies = {"http": proxy, "https": proxy} if proxy else None
            async with AsyncSession(proxies=proxies, curl_options={CurlOpt.CONNECT_TO:mapping}, impersonate="chrome", timeout=REQUEST_TIMEOUT, trust_env=False) as session:
                return self._parse(await session.get(URL,allow_redirects=False))
        except Exception as error:
            return request_failure("ippure", error)
        finally:
            if mapping is not None:lib.curl_slist_free_all(mapping)
