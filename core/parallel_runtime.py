"""Temporary Mihomo core with one independent inbound and selector per worker."""
import asyncio
import copy
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
import uuid
from urllib.parse import unquote
import aiohttp
import yaml
from .clash_api import ClashController

CHECK_HOSTS = ('ip.xbuding.com', 'my.ippure.com')

def worker_count(config):
    value = config.get('concurrency', 8)
    if isinstance(value, bool):
        raise ValueError('节点并发数须为 1–8 的整数')
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        raise ValueError('节点并发数须为 1–8 的整数')
    if number != float(value) or not 1 <= number <= 8:
        raise ValueError('节点并发数须为 1–8 的整数')
    return number

def find_core(config):
    supplied = config.get('mihomo_path', '').strip()
    candidates = [supplied] if supplied else [
        r'D:\clash\verge-mihomo.exe',
        r'D:\Clash Verge\verge-mihomo.exe',
        shutil.which('mihomo'), shutil.which('verge-mihomo'),
    ]
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return str(Path(candidate).resolve())
    raise ValueError('未找到 Mihomo 内核，请在可选配置中填写 Clash Verge 的 verge-mihomo.exe 路径')


def runtime_dns(document):
    """Preserve resolvers without loading routing databases in a fresh core."""
    dns = copy.deepcopy(document.get('dns') or {})
    routed = dns.get('respect-rules') is True
    dns.update({'enable':True,'listen':'','enhanced-mode':'redir-host',
                'ipv6':False,'respect-rules':False})
    dns.setdefault('default-nameserver',['223.5.5.5','119.29.29.29'])
    dns.setdefault('nameserver',['223.5.5.5','119.29.29.29'])
    dns.setdefault('proxy-server-nameserver',copy.deepcopy(dns['nameserver']))

    def needs_database(value):
        return any(part.strip().lower().startswith(('geosite:','geoip:','rule-set:'))
                   for part in str(value).split(','))

    for key in ('nameserver-policy','proxy-server-nameserver-policy'):
        if isinstance(dns.get(key),dict):
            dns[key] = {domain:servers for domain,servers in dns[key].items()
                        if not needs_database(domain)}
    # This core has no subscription rules (only MATCH,REJECT). A routed DoH
    # upstream may therefore be unreachable. Race the subscription's bootstrap
    # resolvers for the two public check hosts only, never for node domains.
    primary = dns['nameserver']
    bootstrap = dns['proxy-server-nameserver']
    if (routed and isinstance(primary, list) and isinstance(bootstrap, list)
            and primary and bootstrap and primary != bootstrap):
        policies = dns.get('nameserver-policy') or {}
        servers = primary + [server for server in bootstrap if server not in primary]
        for host in CHECK_HOSTS:
            if not any(_covers_host(key, host) for key in policies):
                policies[host] = servers.copy()
        dns['nameserver-policy'] = policies
    # Mihomo's default GeoIP fallback filtering also needs country.mmdb.
    filters = dns.get('fallback-filter') or {}
    filters['geoip'] = False
    filters.pop('geosite',None)
    if isinstance(filters.get('domain'),list):
        filters['domain'] = [domain for domain in filters['domain'] if not needs_database(domain)]
    dns['fallback-filter'] = filters
    # Fake-IP rules have no purpose in this temporary redir-host DNS resolver.
    for key in ('fake-ip-filter','fake-ip-filter-mode','fake-ip-range','fake-ip-range6','fake-ip-ttl'):
        dns.pop(key,None)
    return dns


def _covers_host(policy, host):
    """Do not shadow explicit exact, suffix or wildcard policies."""
    for pattern in str(policy).lower().split(','):
        pattern = pattern.strip().rstrip('.')
        if pattern.startswith(('+.', '*.')):
            if host.endswith(pattern[1:]) or (pattern[0] == '+' and host == pattern[2:]):
                return True
        elif pattern == host or pattern == '*' or (pattern.startswith('.') and host.endswith(pattern)):
            return True
    return False


def dependency_groups(document):
    """Keep groups needed by node dialer chains and DNS proxy routing."""
    proxies = {p['name']: p for p in document.get('proxies', [])}
    groups = {g['name']: g for g in document.get('proxy-groups', [])}
    needed = {}
    visiting = set()
    def visit(name):
        if not name or name in ('DIRECT', 'REJECT', 'PASS'):return
        if name in visiting:raise ValueError(f'代理链出现循环引用：{name}')
        if name in needed:return
        visiting.add(name)
        if name in proxies:
            visit(proxies[name].get('dialer-proxy'))
        elif name in groups:
            group = copy.deepcopy(groups[name])
            if group.get('use'):
                raise ValueError(f'代理链“{name}”依赖远程 provider，请先导出包含完整节点的运行配置')
            for member in group.get('proxies', []):visit(member)
            needed[name] = group
        else:
            raise ValueError(f'代理链引用了 YAML 中不存在的节点或分组：{name}')
        visiting.remove(name)
    for proxy in proxies.values():visit(proxy.get('dialer-proxy'))
    # A DNS URL can route through a named proxy/group, e.g. ...#Auto&h3=true.
    # Without that group Mihomo interprets its name as a network interface and
    # /dns/query fails with "interface not found" before any node is checked.
    # Walk only the sanitized DNS config: removed geodata policies need no groups.
    def visit_dns(value):
        if isinstance(value,dict):
            for servers in value.values():visit_dns(servers)
        elif isinstance(value,list):
            for server in value:visit_dns(server)
        elif isinstance(value,str) and '#' in value:
            for parameter in value.split('#',1)[1].split('&'):
                name=unquote(parameter)
                if name in groups or name in proxies:visit(name)
    visit_dns(runtime_dns(document))
    return list(needed.values())

class ParallelRuntime:
    def __init__(self, document, nodes, config):
        # The web parser uses ruamel CommentedMap/Seq; PyYAML only accepts plain values.
        self.document = json.loads(json.dumps(document,ensure_ascii=False))
        self.nodes = json.loads(json.dumps(nodes,ensure_ascii=False))
        self.count = min(worker_count(config), len(nodes))
        self.executable = find_core(config)
        self.process = None
        self.reader = None
        self.workdir = None
        self.temp_root = Path(tempfile.gettempdir()).resolve()
        self.log = []
        self.log_events = []
        self.log_sequence = 0
        self.workers = []
        self.controller = None
        self.prefix = '__ipq_' + uuid.uuid4().hex[:12]
        self.secret = secrets.token_urlsafe(24)
        all_nodes = self.document.get('proxies', [])
        names = [p.get('name') for p in all_nodes]
        if not nodes or len(names) != len(set(names)) or any(not isinstance(n,str) or not n for n in names):
            raise ValueError('YAML 节点名称为空或重复')
        self.groups = dependency_groups(self.document)

    async def __aenter__(self):
        try:
            await self.start()
            return self
        except BaseException:
            await self.close()
            raise

    async def __aexit__(self, *args):
        await self.close()

    async def start(self):
        self.workdir = tempfile.TemporaryDirectory(prefix='clash-ip-checker-',dir=self.temp_root)
        sockets = []
        try:
            for _ in range(self.count + 1):
                sock = socket.socket()
                sock.bind(('127.0.0.1',0))
                sockets.append(sock)
            ports = [s.getsockname()[1] for s in sockets]
            self.api_port = ports[0]
            names = [p['name'] for p in self.nodes]
            listeners = []
            groups = copy.deepcopy(self.groups)
            for index, port in enumerate(ports[1:]):
                selector = f'{self.prefix}_{index}'
                groups.append({'name':selector,'type':'select','proxies':names})
                listeners.append({'name':selector,'type':'http','listen':'127.0.0.1','port':port,'proxy':selector})
                self.workers.append({'id':index,'selector':selector,'port':port,'proxy_url':f'http://127.0.0.1:{port}'})
            # Node domains can require the subscription's private DNS resolvers.
            dns = runtime_dns(self.document)
            core_config = {
                'mode':'rule', 'log-level':'warning', 'allow-lan':False, 'ipv6':True,
                'external-controller':f'127.0.0.1:{self.api_port}', 'secret':self.secret,
                'profile':{'store-selected':False}, 'tun':{'enable':False},
                'geo-auto-update':False,
                'dns':dns,
                'proxies':copy.deepcopy(self.document['proxies']),
                'proxy-groups':groups, 'listeners':listeners, 'rules':['MATCH,REJECT'],
                'hosts':copy.deepcopy(self.document.get('hosts',{})),
            }
            path = Path(self.workdir.name)/'config.yaml'
            path.write_text(yaml.safe_dump(core_config,allow_unicode=True,sort_keys=False),encoding='utf-8')
        finally:
            for sock in sockets:sock.close()
        # Child inherits the foreground launcher's Windows Job. No detached service.
        kwargs = {'creationflags':0x08000000} if os.name=='nt' else {}
        # Popen works with either Windows event loop; single-process Uvicorn also
        # provides the Proactor loop needed by Playwright browser workers.
        self.process = subprocess.Popen(
            [self.executable,'-d',self.workdir.name,'-f',str(path)],
            stdout=subprocess.PIPE,stderr=subprocess.STDOUT,**kwargs)
        self.reader = asyncio.create_task(self._read_log())
        self.controller = ClashController(f'http://127.0.0.1:{self.api_port}',self.secret)
        deadline = time.monotonic()+12
        async with aiohttp.ClientSession(headers=self.controller.headers) as session:
            while time.monotonic()<deadline:
                if self.process.poll() is not None:
                    raise RuntimeError('临时检测内核未能启动：'+self._safe_log())
                try:
                    async with session.get(self.controller.api_url+'/proxies',timeout=.5) as response:
                        if response.status==200:
                            live=(await response.json()).get('proxies',{})
                            if all(w['selector'] in live for w in self.workers):
                                print(f'[Parallel] 临时内核已就绪，节点并发数 {self.count}',flush=True)
                                return
                except (aiohttp.ClientError,asyncio.TimeoutError):pass
                await asyncio.sleep(.1)
        raise RuntimeError('临时检测内核启动超时：'+self._safe_log())

    async def _read_log(self):
        while line:=await asyncio.to_thread(self.process.stdout.readline):
            message=line.decode('utf-8',errors='replace').strip()
            self.log_sequence+=1
            self.log_events.append((self.log_sequence,message))
            self.log_events=self.log_events[-100:]
            self.log.append(message)
            self.log=self.log[-30:]

    def _safe_log(self):
        # Never include connection passwords or API credentials in HTTP error details.
        text=' | '.join(self.log[-3:])
        return self._redact(text)[:600]

    def _redact(self, text):
        for proxy in self.document.get('proxies',[]):
            for key in ('password','uuid','private-key'):
                value=proxy.get(key)
                if value:text=text.replace(str(value),'[redacted]')
        return text.replace(self.secret,'[redacted]')

    def error_for(self, worker):
        lines=[line for sequence,line in self.log_events if sequence>worker.get('_log_after',0) and worker['selector'] in line and ('error:' in line or 'level=error' in line)]
        if not lines:return ''
        text=lines[-1].split('error:',1)[-1].strip().rstrip('"')
        return self._redact(text)[:350]

    async def select(self, worker, name):
        worker['_log_after']=self.log_sequence
        if not await self.controller.switch_proxy(worker['selector'],name):
            raise RuntimeError(self.controller.last_error)

    async def close(self):
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:await asyncio.to_thread(self.process.wait,timeout=3)
            except subprocess.TimeoutExpired:
                self.process.kill();await asyncio.to_thread(self.process.wait)
        if self.reader:
            await asyncio.gather(self.reader,return_exceptions=True)
        if self.process and self.process.stdout:self.process.stdout.close()
        if self.workdir:
            path=Path(self.workdir.name).resolve()
            if not path.is_relative_to(self.temp_root) or not path.name.startswith('clash-ip-checker-'):
                raise ValueError('拒绝清理本次临时目录以外的路径')
            self.workdir.cleanup()
            self.workdir=None
        print('[Parallel] 临时检测内核和入口已关闭',flush=True)
