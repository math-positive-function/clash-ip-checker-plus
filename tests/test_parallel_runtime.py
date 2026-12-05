import asyncio
import json
from pathlib import Path
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from curl_cffi.requests import AsyncSession

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from core.parallel_runtime import ParallelRuntime, dependency_groups, worker_count, find_core
from core.parallel_batch import run_parallel

class RuntimeChecks(unittest.TestCase):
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

class BatchChecks(unittest.IsolatedAsyncioTestCase):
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
            runtime=ParallelRuntime({'proxies':proxies},proxies,{'concurrency':2,'mihomo_path':core})
            ports=[]
            async with runtime:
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
