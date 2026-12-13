import asyncio
import json
from pathlib import Path
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch, AsyncMock
from curl_cffi.requests import AsyncSession

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from core.parallel_runtime import ParallelRuntime, dependency_groups, worker_count, find_core, runtime_dns
from core.parallel_batch import run_parallel

class RuntimeChecks(unittest.TestCase):
    def test_routed_dns_only_adds_resolvers_for_public_check_hosts(self):
        import copy
        direct = ['https://dns.example/dns-query']
        routed = ['https://upstream.example/dns-query']
        document = {'dns': {'respect-rules': True, 'nameserver': routed,
                            'proxy-server-nameserver': direct,
                            'nameserver-policy': {'geosite:cn,private': direct, '+.node.example': direct}}}
        original = copy.deepcopy(document)
        dns = runtime_dns(document)
        self.assertEqual(dns['nameserver-policy'], {
            '+.node.example': direct, 'ip.xbuding.com': routed + direct,
            'my.ippure.com': routed + direct})
        self.assertEqual(dns['proxy-server-nameserver'], direct)
        self.assertEqual(dns['nameserver'], routed)
        self.assertEqual(document, original)
        document['dns']['respect-rules'] = False
        self.assertEqual(runtime_dns(document)['nameserver-policy'], {'+.node.example': direct})

    def test_existing_check_host_policies_take_precedence(self):
        policies = {'+.xbuding.com': ['1.1.1.1'], 'my.ippure.com': ['8.8.8.8']}
        dns = runtime_dns({'dns': {'respect-rules': True, 'nameserver': ['1.1.1.1'],
                                   'proxy-server-nameserver': ['223.5.5.5'],
                                   'nameserver-policy': policies}})
        self.assertEqual(dns['nameserver-policy'], policies)

    def test_dns_preserves_private_resolvers_without_geodata_dependencies(self):
        import copy
        document={'dns':{
            'proxy-server-nameserver':['https://private.example/dns-query'],
            'nameserver':['223.5.5.5','119.29.29.29'],
            'fallback':['1.1.1.1','8.8.8.8'],
            'fallback-filter':{'geoip':True,'geosite':['gfw'],'ipcidr':['240.0.0.0/4']},
            'nameserver-policy':{'geosite:cn,private':['223.5.5.5'],'+.private.example':['119.29.29.29']},
            'proxy-server-nameserver-policy':{'rule-set:private':['223.5.5.5'],'+.node.example':['119.29.29.29']},
            'fake-ip-filter':['geosite:private'],'listen':':53',
        }}
        original=copy.deepcopy(document)
        dns=runtime_dns(document)
        self.assertEqual(dns['proxy-server-nameserver'],document['dns']['proxy-server-nameserver'])
        self.assertEqual(dns['nameserver'],document['dns']['nameserver'])
        self.assertEqual(dns['fallback'],document['dns']['fallback'])
        self.assertEqual(set(dns['nameserver-policy']),{'+.private.example'})
        self.assertEqual(set(dns['proxy-server-nameserver-policy']),{'+.node.example'})
        self.assertFalse(dns['fallback-filter']['geoip'])
        self.assertNotIn('geosite',dns['fallback-filter'])
        self.assertNotIn('fake-ip-filter',dns)
        self.assertEqual(document,original)

    def test_default_fallback_filter_does_not_load_geoip(self):
        self.assertFalse(runtime_dns({'dns':{'fallback':['1.1.1.1']}})['fallback-filter']['geoip'])

    def test_error_log_does_not_reuse_previous_nodes_failure(self):
        runtime=ParallelRuntime.__new__(ParallelRuntime)
        runtime.document={'proxies':[]};runtime.secret='test-secret'
        runtime.log_events=[(1,'dial worker0 error: old timeout'),(2,'dial worker1 error: other worker'),(3,'dial worker0 error: current failure')]
        worker={'selector':'worker0','_log_after':1}
        self.assertEqual(runtime.error_for(worker),'current failure')
        worker['_log_after']=3
        self.assertEqual(runtime.error_for(worker),'')

    def test_invalid_concurrency(self):
        for value in (0,9,1.5,True,'bad'):
            with self.assertRaises(ValueError):worker_count({'concurrency':value})
        self.assertEqual(worker_count({'concurrency':4}),4)
        self.assertEqual(worker_count({}),8)

    def test_chain_dependencies_and_missing_reference(self):
        document={'proxies':[{'name':'A','dialer-proxy':'chain'},{'name':'B'}],
                  'proxy-groups':[{'name':'unused','type':'select','proxies':['A']},{'name':'chain','type':'select','proxies':['B']}]}
        self.assertEqual([g['name'] for g in dependency_groups(document)],['chain'])
        document['proxies'][1]['dialer-proxy']='absent'
        with self.assertRaisesRegex(ValueError,'不存在'):dependency_groups(document)

    def test_dns_routes_keep_transitive_groups_and_original_settings(self):
        import copy
        document={'proxies':[{'name':'A'},{'name':'B'}],
                  'proxy-groups':[
                      {'name':'Auto','type':'url-test','proxies':['Nested','B'],
                       'url':'https://www.gstatic.com/generate_204','interval':300,'lazy':True},
                      {'name':'Nested','type':'select','proxies':['A']},
                      {'name':'Unused','type':'select','proxies':['B']},
                  ],
                  'dns':{'nameserver':['https://dns.example/dns-query#Auto&h3=true'],
                         'nameserver-policy':{'+.example':['tls://1.1.1.1#Nested']},
                         'proxy-server-nameserver':['223.5.5.5#DIRECT']}}
        original=copy.deepcopy(document)
        groups=dependency_groups(document)
        self.assertEqual([g['name'] for g in groups],['Nested','Auto'])
        self.assertEqual(groups[1],document['proxy-groups'][0])
        self.assertEqual(document,original)

    def test_dns_interfaces_and_removed_policies_do_not_add_groups(self):
        document={'proxies':[{'name':'A'}],
                  'proxy-groups':[{'name':'Removed','type':'select','proxies':['A']}],
                  'dns':{'nameserver':['https://dns.example/dns-query#Ethernet'],
                         'nameserver-policy':{'geosite:cn':['223.5.5.5#Removed']}}}
        self.assertEqual(dependency_groups(document),[])

    def test_dns_dependency_uses_existing_cycle_and_provider_validation(self):
        document={'proxies':[{'name':'A'}],
                  'proxy-groups':[{'name':'DNS','type':'select','proxies':['DNS']}],
                  'dns':{'fallback':['1.1.1.1#DNS']}}
        with self.assertRaisesRegex(ValueError,'循环'):dependency_groups(document)
        document['proxy-groups']=[{'name':'DNS','type':'select','use':['remote']}]
        with self.assertRaisesRegex(ValueError,'provider'):dependency_groups(document)

class BatchChecks(unittest.IsolatedAsyncioTestCase):
    async def test_real_core_resolves_dns_through_retained_group(self):
        """Offline DNS fixture catches missing #group dependencies in a real core."""
        try:core=find_core({})
        except ValueError:self.skipTest('Mihomo not installed')
        import struct
        seen=[]
        async def dns_server(reader,writer):
            try:
                size=struct.unpack('!H',await reader.readexactly(2))[0]
                query=await reader.readexactly(size)
                seen.append(query)
                # Echo the question and return a fixed public A record.
                end=12
                while query[end]:end+=query[end]+1
                end+=5
                answer=(query[:2]+struct.pack('!HHHHH',0x8180,1,1,0,0)+query[12:end]
                        +b'\xc0\x0c'+struct.pack('!HHIH',1,1,60,4)+b'\x01\x01\x01\x01')
                writer.write(struct.pack('!H',len(answer))+answer)
                await writer.drain()
            finally:writer.close();await writer.wait_closed()
        server=await asyncio.start_server(dns_server,'127.0.0.1',0)
        try:
            port=server.sockets[0].getsockname()[1]
            proxies=[{'name':'local-fixture','type':'http','server':'127.0.0.1','port':9}]
            document={'proxies':proxies,
                      'proxy-groups':[{'name':'dns-route','type':'select','proxies':['DIRECT']}],
                      'dns':{'nameserver':[f'tcp://127.0.0.1:{port}#dns-route']}}
            async with ParallelRuntime(document,proxies,{'concurrency':1,'mihomo_path':core}) as runtime:
                self.assertEqual(await runtime.controller.resolve_ipv4('probe.invalid'),'1.1.1.1')
                self.assertTrue(seen)
            # The only working server is the subscription's bootstrap resolver.
            # The normal routed resolver cannot be reached in the isolated core.
            document['dns'] = {'respect-rules': True,
                               'nameserver': ['tcp://127.0.0.1:1'],
                               'proxy-server-nameserver': [f'tcp://127.0.0.1:{port}']}
            async with ParallelRuntime(document,proxies,{'concurrency':1,'mihomo_path':core}) as runtime:
                for host in ('ip.xbuding.com','my.ippure.com'):
                    self.assertEqual(await runtime.controller.resolve_ipv4(host),'1.1.1.1')
        finally:server.close();await server.wait_closed()

    async def test_real_core_starts_without_geodata_download(self):
        try:core=find_core({})
        except ValueError:self.skipTest('Mihomo not installed')
        proxies=[{'name':'local-fixture','type':'http','server':'127.0.0.1','port':9}]
        document={'proxies':proxies,'dns':{
            'default-nameserver':['223.5.5.5','119.29.29.29'],
            'nameserver':['223.5.5.5','119.29.29.29'],
            'proxy-server-nameserver':['223.5.5.5','119.29.29.29'],
            'fallback':['1.1.1.1','8.8.8.8'],
            'fallback-filter':{'geoip':True,'geoip-code':'CN','geosite':['gfw'],'ipcidr':['240.0.0.0/4']},
            'nameserver-policy':{'geosite:cn,private':['223.5.5.5']},
            'enhanced-mode':'fake-ip','fake-ip-filter':['geosite:private'],
        }}
        runtime=ParallelRuntime(document,proxies,{'concurrency':1,'mihomo_path':core})
        async with runtime:
            folder=Path(runtime.workdir.name)
            for name in ('GeoSite.dat','GeoIP.dat','geosite.dat','geoip.dat','country.mmdb'):
                self.assertFalse((folder/name).exists(),name)
            self.assertIsNone(runtime.process.poll())
        self.assertIsNone(runtime.workdir)

    async def test_real_core_two_nodes_overlap_and_keep_independent_routes(self):
        """Two local CONNECT proxies serve distinct exits; neither relies on the Internet."""
        try:core=find_core({})
        except ValueError:self.skipTest('Mihomo not installed')
        both=asyncio.Event();entered=[];errors=[]
        async def upstream(reader,writer,label):
            try:
                header=await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'),3)
                if header.startswith(b'CONNECT '):
                    writer.write(b'HTTP/1.1 200 Connection established\r\n\r\n');await writer.drain()
                    await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'),3)
                entered.append(label)
                if len(entered)==2:both.set()
                await asyncio.wait_for(both.wait(),3)
                payload=json.dumps({'ip':f'203.0.113.{label}','node':label}).encode()
                writer.write(b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: '+str(len(payload)).encode()+b'\r\n\r\n'+payload)
                await writer.drain()
            except Exception as error:errors.append(repr(error))
            finally:writer.close();await writer.wait_closed()
        servers=[];runtime=None
        try:
            proxies=[]
            for label in (1,2):
                server=await asyncio.start_server(lambda r,w,n=label:upstream(r,w,n),'127.0.0.1',0)
                servers.append(server)
                proxies.append({'name':f'Node{label}','type':'http','server':'127.0.0.1','port':server.sockets[0].getsockname()[1]})
            dns={'proxy-server-nameserver':['https://dns.alidns.com/dns-query'],
                 'nameserver':['119.29.29.29'],'listen':':53','enhanced-mode':'fake-ip'}
            document={'proxies':proxies,'dns':dns}
            runtime=ParallelRuntime(document,proxies,{'concurrency':2,'mihomo_path':core})
            ports=[]
            async with runtime:
                import yaml
                generated=yaml.safe_load((Path(runtime.workdir.name)/'config.yaml').read_text(encoding='utf-8'))
                self.assertEqual(generated['dns']['proxy-server-nameserver'],dns['proxy-server-nameserver'])
                self.assertEqual(generated['dns']['nameserver'],dns['nameserver'])
                self.assertEqual(generated['dns']['listen'],'')
                self.assertEqual(generated['dns']['enhanced-mode'],'redir-host')
                self.assertEqual(document['dns']['listen'],':53')
                ports=[runtime.api_port]+[w['port'] for w in runtime.workers]
                # Selections are made before overlapping requests; changing one cannot alter the other.
                for worker,proxy in zip(runtime.workers,proxies):await runtime.select(worker,proxy['name'])
                async def query(worker):
                    async with AsyncSession(proxy=worker['proxy_url'],timeout=5,trust_env=False) as session:
                        response=await session.get('http://proof.invalid/info')
                        return response.json()
                results=await asyncio.gather(*(query(w) for w in runtime.workers))
                self.assertEqual([r['ip'] for r in results],['203.0.113.1','203.0.113.2'])
                self.assertEqual(set(entered),{1,2})
                self.assertFalse(errors,errors)
            self.assertIsNotNone(runtime.process.returncode)
            self.assertIsNone(runtime.workdir)
            for port in ports:
                with self.assertRaises(OSError):await asyncio.open_connection('127.0.0.1',port)
        finally:
            if runtime:await runtime.close()
            for server in servers:server.close();await server.wait_closed()

    async def test_browser_workers_keep_bot_results_isolated_and_close(self):
        entered=[];both=asyncio.Event();checkers=[]
        class Runtime:
            def __init__(self,*args):
                self.workers=[{'id':0,'proxy_url':'first'},{'id':1,'proxy_url':'second'}]
                self.controller=SimpleNamespace(resolve_ipv4=None)
            async def __aenter__(self):return self
            async def __aexit__(self,*args):pass
            async def select(self,worker,name):worker['name']=name
        class Checker:
            def __init__(self,**kwargs):
                self.start=AsyncMock();self.stop=AsyncMock();checkers.append(self)
            async def check_fast(self,*args):raise AssertionError('browser mode called API')
            async def check_browser(self,proxy):
                entered.append(proxy)
                if len(entered)==2:both.set()
                await asyncio.wait_for(both.wait(),1)
                return {'ip':proxy,'bot_score':'12%' if proxy=='first' else '34%',
                        'source':'ippure','pure_score':'10%'}
        proxies=[{'name':'A'},{'name':'B'}]
        state=SimpleNamespace(original_yaml={'proxies':proxies},is_running=True,nodes=[{},{}],progress=0,events=[],active_runtime=None)
        with patch('core.parallel_batch.ParallelRuntime',Runtime),patch('core.parallel_batch.IPChecker',Checker):
            await run_parallel(state,proxies,{'fast_mode':False,'source':'xbuding'})
        self.assertEqual([row['bot'] for row in state.nodes],['12%','34%'])
        self.assertEqual([row['status'] for row in state.nodes],['✅','✅'])
        for checker in checkers:
            checker.start.assert_awaited_once();checker.stop.assert_awaited_once()

    async def test_browser_start_failure_aborts_and_cleans_workers(self):
        from core.sources.browser import BrowserUnavailableError
        checker=SimpleNamespace(start=AsyncMock(side_effect=BrowserUnavailableError('missing browser')),stop=AsyncMock())
        runtime=SimpleNamespace(workers=[{'id':0,'proxy_url':'first'}],controller=SimpleNamespace(resolve_ipv4=None))
        context=AsyncMock();context.__aenter__.return_value=runtime
        state=SimpleNamespace(original_yaml={},is_running=True,nodes=[{'status':'pending'}],progress=0,events=[],active_runtime=None)
        with patch('core.parallel_batch.ParallelRuntime',return_value=context),patch('core.parallel_batch.IPChecker',return_value=checker):
            await run_parallel(state,[{'name':'A'}],{'fast_mode':False})
        checker.stop.assert_awaited_once()
        self.assertEqual(state.progress,0)
        self.assertEqual(state.nodes[0]['status'],'pending')
        self.assertTrue(any(event.get('error')=='missing browser' for event in state.events))

    async def test_batch_fills_results_by_original_id_not_completion_order(self):
        entered=[];both=asyncio.Event();closed=[]
        class Runtime:
            def __init__(self,*args):
                self.workers=[{'id':0,'proxy_url':'first'},{'id':1,'proxy_url':'second'}]
                self.controller=SimpleNamespace(resolve_ipv4=None)
            async def __aenter__(self):return self
            async def __aexit__(self,*args):closed.append(True)
            async def select(self,worker,name):worker['name']=name
        class Checker:
            def __init__(self,**kwargs):pass
            async def stop(self):pass
            async def check_fast(self,url,*args):
                entered.append(url)
                if len(entered)==2:both.set()
                await asyncio.wait_for(both.wait(),.5)
                if url=='first':await asyncio.sleep(.01)
                return {'ip':url,'source':'ippure','pure_score':'10%'}
        proxies=[{'name':'A'},{'name':'B'}]
        state=SimpleNamespace(original_yaml={'proxies':proxies},is_running=True,nodes=[{},{}],progress=0,events=[],active_runtime=None)
        with patch('core.parallel_batch.ParallelRuntime',Runtime),patch('core.parallel_batch.IPChecker',Checker):
            await run_parallel(state,proxies,{'concurrency':2})
        self.assertEqual([r['original_name'] for r in state.nodes],['A','B'])
        self.assertEqual([r['ip'] for r in state.nodes],['first','second'])
        self.assertEqual([e['node']['id'] for e in state.events if e['type']=='progress'],[1,0])
        self.assertEqual(state.progress,2)
        self.assertFalse(state.is_running)
        self.assertTrue(closed)

if __name__=='__main__':unittest.main(verbosity=2)
