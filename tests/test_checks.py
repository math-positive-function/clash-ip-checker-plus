import asyncio
import sys
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from core.ip_checker import IPChecker
from core.sources.base import failure, request_failure, RETRY_DELAY
from core.sources.browser import BrowserUnavailableError
from core.sources.ping0 import Ping0Source
from core.sources.ippure import IPPureSource

def good(source, score=10, ip='203.0.113.10'):
    return {'source': source, 'ip': ip, 'pure_score': f'{score}%', 'error': None}

class Checks(unittest.IsolatedAsyncioTestCase):
    async def test_sources_run_concurrently_and_prefer_requested_source(self):
        checker=IPChecker();entered=[];both=asyncio.Event()
        async def run(name):
            entered.append(name)
            if len(entered)==2:both.set()
            await asyncio.wait_for(both.wait(), .5)
            return good(name, 90 if name=='ippure' else 10)
        checker.ippure.check=lambda proxy:run('ippure')
        checker.ping0.check=lambda proxy:run('ping0')
        result=await checker.check_fast('http://localhost:1','ippure',True)
        self.assertEqual(result['source'],'ippure')
        self.assertEqual(result['pure_score'],'90%')
        self.assertEqual(set(result['source_details']),{'ippure','ping0'})

    async def test_successful_primary_cancels_secondary_and_waits_for_cleanup(self):
        checker=IPChecker();entered=asyncio.Event();cleanup=asyncio.Event();cancelled=asyncio.Event()
        async def primary(proxy):
            await entered.wait();return good('ping0')
        checker.ping0.check=primary
        async def secondary(proxy):
            entered.set()
            try:await asyncio.Event().wait()
            finally:
                cancelled.set();await cleanup.wait()
        checker.ippure.check=secondary
        task=asyncio.create_task(checker.check_fast(None,'ping0',True))
        await cancelled.wait()
        self.assertFalse(task.done())
        cleanup.set();result=await asyncio.wait_for(task,.5)
        self.assertEqual(result['source'],'ping0')
        self.assertEqual(result['pure_score'],'10%')

    async def test_cancel_drains_both_workers(self):
        checker=IPChecker();entered=[];both=asyncio.Event();exited=[]
        async def worker(name):
            entered.append(name)
            if len(entered)==2:both.set()
            try:await asyncio.Event().wait()
            finally:exited.append(name)
        checker.ping0.check=lambda proxy:worker('ping0')
        checker.ippure.check=lambda proxy:worker('ippure')
        task=asyncio.create_task(checker.check_fast(None,'ippure',True))
        await both.wait();task.cancel()
        with self.assertRaises(asyncio.CancelledError):await task
        self.assertEqual(set(exited),{'ping0','ippure'})

    async def test_ipv6_without_score_is_failure_and_fallback_keeps_own_ip(self):
        checker=IPChecker()
        checker.ippure.check=AsyncMock(return_value={**failure('ippure','IPv6 没有评分'),'ip':'2001:db8::1'})
        checker.ping0.check=AsyncMock(return_value=good('ping0',21,'203.0.113.2'))
        result=await checker.check_fast(None,'ippure',True)
        self.assertEqual((result['source'],result['ip'],result['pure_score']),('ping0','203.0.113.2','21%'))

    async def test_errors_preserved_and_no_cross_source_cache(self):
        checker=IPChecker();checker.cache['203.0.113.10']=good('ping0',0)
        checker.ippure.check=AsyncMock(return_value=failure('ippure','TLS 连接被中断'))
        checker.ping0.check=AsyncMock(return_value=failure('ping0','HTTP 403'))
        result=await checker.check_fast(None,'ippure',True)
        self.assertIn('ippure: TLS 连接被中断',result['error'])
        self.assertIn('ping0: HTTP 403',result['error'])
        self.assertEqual(result['pure_score'],'❓')

    async def test_transient_error_retries_once_with_identical_source_and_proxy(self):
        checker=IPChecker()
        checker.ping0.check=AsyncMock(side_effect=[failure('ping0','timeout',retryable=True),good('ping0')])
        checker.ippure.check=AsyncMock()
        with patch('core.ip_checker.asyncio.sleep',new_callable=AsyncMock) as pause:
            result=await checker.check_fast('http://localhost:1','ping0',False)
        self.assertEqual(checker.ping0.check.await_count,2)
        self.assertTrue(all(call.args==('http://localhost:1',) for call in checker.ping0.check.await_args_list))
        checker.ippure.check.assert_not_awaited()
        pause.assert_awaited_once_with(RETRY_DELAY)
        self.assertEqual(result['source_details']['ping0']['attempts'],2)
        self.assertIsNone(result['error'])

    async def test_each_source_stops_after_two_failures_and_keeps_error_kind(self):
        for name in ('ippure','ping0'):
            checker=IPChecker()
            check=AsyncMock(return_value=failure(name,'timeout',retryable=True,kind='timeout'))
            getattr(checker,name).check=check
            with patch('core.ip_checker.asyncio.sleep',new_callable=AsyncMock):
                result=await checker.check_fast(None,name,False)
            self.assertEqual(check.await_count,2)
            self.assertEqual(result['source_details'][name]['attempts'],2)
            self.assertEqual(result['error_kind'],'timeout')
            self.assertIn('尝试 2 次',result['error'])

    async def test_semantic_and_certificate_errors_are_not_retried(self):
        checker=IPChecker()
        for kind in ('ipv6','parse','certificate','challenge'):
            checker.ippure.check=AsyncMock(return_value=failure('ippure',kind,kind=kind))
            with patch('core.ip_checker.asyncio.sleep',new_callable=AsyncMock) as pause:
                result=await checker.check_fast(None,'ippure',False)
            checker.ippure.check.assert_awaited_once()
            pause.assert_not_awaited()
            self.assertEqual(result['source_details']['ippure']['attempts'],1)

    async def test_cancellation_during_retry_delay_never_starts_second_request(self):
        checker=IPChecker();entered=asyncio.Event()
        checker.ippure.check=AsyncMock(return_value=failure('ippure','timeout',retryable=True))
        async def pause(delay):
            entered.set();await asyncio.Event().wait()
        with patch('core.ip_checker.asyncio.sleep',side_effect=pause):
            task=asyncio.create_task(checker.check_fast(None,'ippure',False))
            await entered.wait();task.cancel()
            with self.assertRaises(asyncio.CancelledError):await task
        checker.ippure.check.assert_awaited_once()

    async def test_browser_retry_keeps_proxy_and_initialization_errors_abort(self):
        checker=IPChecker()
        checker.browser_source.check=AsyncMock(side_effect=[failure('ippure','timeout',retryable=True),good('ippure')])
        with patch('core.ip_checker.asyncio.sleep',new_callable=AsyncMock) as pause:
            result=await checker.check_browser(proxy='http://localhost:1')
        self.assertEqual(checker.browser_source.check.await_count,2)
        self.assertTrue(all(call.args==('http://localhost:1',) for call in checker.browser_source.check.await_args_list))
        self.assertEqual(result['attempts'],2)
        pause.assert_awaited_once_with(RETRY_DELAY)
        checker.browser_source.check=AsyncMock(side_effect=BrowserUnavailableError('browser unavailable'))
        with self.assertRaises(BrowserUnavailableError):await checker.check_browser()
        checker.browser_source.check.assert_awaited_once()

    async def test_ping0_missing_score_or_challenge_is_not_success(self):
        class Response:
            status_code=200
            text="window.ip = '203.0.113.1';"
        class Session:
            def __init__(self,**kwargs):pass
            async def __aenter__(self):return self
            async def __aexit__(self,*args):pass
            async def get(self,url,**kwargs):return Response()
        with patch('core.sources.ping0.AsyncSession',Session),patch.object(Ping0Source,'_ipv4',AsyncMock(return_value='1.1.1.1')):
            result=await Ping0Source().check()
            self.assertTrue(result['error'])
            self.assertEqual(result['ip'],'203.0.113.1')
            Response.text='<title>Just a moment...</title>'
            self.assertEqual((await Ping0Source().check())['error_kind'],'challenge')

    async def test_async_ippure_no_executor_worker_survives_cancel(self):
        entered=asyncio.Event();exited=asyncio.Event()
        class Session:
            def __init__(self,**kwargs):pass
            async def __aenter__(self):return self
            async def __aexit__(self,*args):exited.set()
            async def get(self,url,**kwargs):
                entered.set();await asyncio.Event().wait()
        with patch('core.sources.ippure.AsyncSession',Session),patch.object(IPPureSource,'_ipv4',AsyncMock(return_value='1.1.1.1')):
            task=asyncio.create_task(IPPureSource().check())
            await entered.wait();task.cancel()
            with self.assertRaises(asyncio.CancelledError):await task
            self.assertTrue(exited.is_set())

if __name__=='__main__':unittest.main()
