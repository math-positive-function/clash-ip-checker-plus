import asyncio
import aiohttp
import urllib.parse
import ipaddress

DNS_TIMEOUT = 6  # Allow Mihomo's 5-second upstream deadline to report its cause.

class ClashController:
    def __init__(self, api_url, secret=""):
        self.api_url = api_url.rstrip('/')
        self.last_error = ""
        self.headers = {
            "Authorization": f"Bearer {secret}",
            "Content-Type": "application/json"
        }

    async def resolve_ipv4(self, host):
        async with aiohttp.ClientSession(headers=self.headers,trust_env=False) as session:
            try:
                async with session.get(self.api_url+'/dns/query',params={'name':host,'type':'A'},timeout=DNS_TIMEOUT) as response:
                    if response.status!=200:
                        # Never expose raw upstream URLs or credentials in the UI.
                        body = (await response.text()).lower()
                        reason = '请检查内核 DNS 配置'
                        if any(term in body for term in ('deadline exceeded','timeout','timed out')):
                            reason = '上游 DNS 超时，请检查解析器和分流设置'
                        elif 'interface not found' in body:
                            reason = 'DNS 指定的代理组或网络接口不存在'
                        elif 'dns section is disabled' in body:
                            reason = '内核未启用 DNS'
                        raise RuntimeError(f'内核 DNS 查询返回 HTTP {response.status}，{reason}')
                    data=await response.json()
            except asyncio.TimeoutError as error:
                raise RuntimeError('内核 DNS 查询超时，请检查解析器和分流设置') from error
        for answer in data.get('Answer',[]):
            try:
                address=ipaddress.ip_address(answer.get('data',''))
                if address.version==4 and address.is_global:return str(address)
            except ValueError:pass
        raise ValueError(f'{host} 没有可用的 IPv4 解析结果')

    async def switch_proxy(self, selector, proxy_name):
        """Switches the selector to the specified proxy."""
        self.last_error = ""
        url = f"{self.api_url}/proxies/{urllib.parse.quote(selector, safe='')}"
        payload = {"name": proxy_name}
        try:
            async with aiohttp.ClientSession() as session:
                async with session.put(url, json=payload, headers=self.headers, timeout=5) as resp:
                    if resp.status == 204:
                        return True
                    else:
                        detail = (await resp.text())[:300]
                        self.last_error = f"Clash 切换返回 HTTP {resp.status}: {detail}"
                        print(f"Failed to switch to {proxy_name}. Status: {resp.status}")
                        return False
        except Exception as e:
            self.last_error = f"Clash 切换请求失败: {e}"
            print(f"API Error switching to {proxy_name}: {e}")
            return False

    async def set_mode(self, mode):
        """Sets the Clash mode (global, rule, direct)."""
        url = f"{self.api_url}/configs"
        payload = {"mode": mode}
        try:
            async with aiohttp.ClientSession() as session:
                async with session.patch(url, json=payload, headers=self.headers, timeout=5) as resp:
                    if resp.status == 204:
                        print(f"Successfully set mode to: {mode}")
                        return True
                    else:
                        print(f"Failed to set mode logic. Status: {resp.status}")
                        return False
        except Exception as e:
            print(f"API Error setting mode: {e}")
            return False

    async def get_running_port(self):
        """Fetches the mixed-port or http-port from running instance."""
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(f"{self.api_url}/configs", headers=self.headers, timeout=5) as resp:
                    if resp.status == 200:
                        conf = await resp.json()
                        if conf.get('mixed-port', 0) != 0: return conf['mixed-port']
                        if conf.get('port', 0) != 0: return conf['port']
                        if conf.get('socks-port', 0) != 0: return conf['socks-port']
        except Exception:
            pass
        return 7897 # Default fallback

    async def get_mode(self):
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(f"{self.api_url}/configs", headers=self.headers, timeout=5) as response:
                    if response.status == 200:
                        return (await response.json()).get("mode")
        except Exception:
            pass
        return None
    
    async def get_proxies(self):
        """Fetches all proxies."""
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(f"{self.api_url}/proxies", headers=self.headers, timeout=5) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        return data.get('proxies', {})
        except Exception as e:
            print(f"Error fetching proxies: {e}")
            return None
