import abc
import asyncio
import ipaddress
import socket
from curl_cffi.curl import ffi, lib
from curl_cffi import CurlOpt
from curl_cffi.requests import AsyncSession
from typing import Dict, Optional

REQUEST_TIMEOUT = 20
REQUEST_ATTEMPTS = 2
RETRY_DELAY = 2
NODE_TIMEOUT = 60
BROWSER_ATTEMPT_TIMEOUT = 40
BROWSER_NODE_TIMEOUT = 90

def failure(source, message, *, retryable=False, kind="source"):
    return {
        "pure_emoji": "❓", "ip_attr": "未知", "ip_src": "未知",
        "pure_score": "❓", "full_string": "",
        "ip": "❓", "source": source, "error": message, "retryable": retryable, "error_kind": kind,
    }

def request_failure(source, error):
    code = getattr(error, "code", None)
    detail = str(error).split(" See https://curl.se/")[0][:220]
    timed_out = code == 28 or isinstance(error, asyncio.TimeoutError)
    if timed_out:
        message, kind = f"请求超时（单次上限 {REQUEST_TIMEOUT} 秒）", "timeout"
    elif code == 35:
        message, kind = f"TLS/连接被中断（curl 35）：{detail}", "connection"
    elif code == 60:
        message, kind = f"TLS 证书校验失败：{detail}", "certificate"
    else:
        message, kind = detail, "connection"
    return failure(source, message, retryable=timed_out or code in (7, 28, 35, 52, 56), kind=kind)

class BaseCheckSource(abc.ABC):
    def __init__(self,resolver=None):
        self.resolver=resolver

    @staticmethod
    def _system_ipv4(host):
        for entry in socket.getaddrinfo(host,443,socket.AF_INET,socket.SOCK_STREAM):
            address=ipaddress.ip_address(entry[4][0])
            if address.is_global:return str(address)
        raise ValueError(f'{host} 没有可用的 IPv4 解析结果')

    async def _ipv4(self,host):
        value=await self.resolver(host) if self.resolver else await asyncio.to_thread(self._system_ipv4,host)
        address=ipaddress.ip_address(value)
        if address.version!=4 or not address.is_global:raise ValueError('检测入口没有有效的公网 IPv4 地址')
        return str(address)

    @staticmethod
    def _mapping(host,address):
        # Only the connection destination changes; HTTPS host/SNI/certificate checks remain.
        mapping=lib.curl_slist_append(ffi.NULL,f'{host}:443:{address}:443'.encode())
        if mapping==ffi.NULL:raise MemoryError('无法创建 IPv4 连接设置')
        return mapping

    async def _check_api(self, source, host, url, proxy):
        try:
            address = await self._ipv4(host)
        except Exception as error:
            return failure(source, f'{host} IPv4 入口解析失败：{str(error) or type(error).__name__}', kind='dns')
        mapping = None
        try:
            mapping = self._mapping(host, address)
            proxies = {"http": proxy, "https": proxy} if proxy else None
            async with AsyncSession(proxies=proxies, curl_options={CurlOpt.CONNECT_TO: mapping},
                                    impersonate="chrome", timeout=REQUEST_TIMEOUT, trust_env=False) as session:
                response = await session.get(url, allow_redirects=False)
                return self._parse(response)
        except Exception as error:
            return request_failure(source, error)
        finally:
            if mapping is not None:
                lib.curl_slist_free_all(mapping)

    def get_emoji(self, percentage_str):
        try:
            val = float(percentage_str.replace('%', ''))
            # Logic from ipcheck.py with user approved thresholds
            if val <= 10: return "⚪"
            if val <= 30: return "🟢"
            if val <= 50: return "🟡"
            if val <= 70: return "🟠"
            if val <= 90: return "🔴"
            return "⚫"
        except Exception:
            return "❓"

    @abc.abstractmethod
    async def check(self, proxy: Optional[str] = None) -> Dict:
        """
        Execute check logic.
        Returns a result dictionary.
        """
        pass
