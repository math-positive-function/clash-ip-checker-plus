import asyncio
from pathlib import Path
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock,Mock,patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from core.sources.browser import BrowserSource,BrowserUnavailableError
from playwright.async_api import TimeoutError as BrowserWaitTimeout
from routers import api

class BrowserTests(unittest.IsolatedAsyncioTestCase):
    async def test_launch_failure_resets_partial_state_and_never_uses_none_context(self):
        chromium=SimpleNamespace(launch=AsyncMock(side_effect=RuntimeError('missing executable')),executable_path='unused')
        manager=SimpleNamespace(start=AsyncMock(return_value=SimpleNamespace(chromium=chromium)),__aexit__=AsyncMock())
        source=BrowserSource()
        with patch('core.sources.browser.async_playwright',return_value=manager),patch.object(source,'installed_channel',return_value='chrome'):
            for _ in range(2):
                with self.assertRaisesRegex(BrowserUnavailableError,'missing executable'):await source.start()
                self.assertIsNone(source.browser)
                self.assertIsNone(source.playwright)
                self.assertIsNone(source._manager)
        self.assertEqual(chromium.launch.await_count,2)
        self.assertEqual(manager.__aexit__.await_count,2)

    async def test_uses_installed_browser_and_reuses_connected_instance(self):
        browser=SimpleNamespace(is_connected=Mock(return_value=True),close=AsyncMock())
        chromium=SimpleNamespace(launch=AsyncMock(return_value=browser))
        manager=SimpleNamespace(start=AsyncMock(return_value=SimpleNamespace(chromium=chromium)),__aexit__=AsyncMock())
        source=BrowserSource()
        with patch('core.sources.browser.async_playwright',return_value=manager),patch.object(source,'installed_channel',return_value='chrome'):
            await source.start();await source.start()
        self.assertEqual(chromium.launch.await_count,1)
        self.assertEqual(chromium.launch.await_args.kwargs['channel'],'chrome')
        self.assertTrue(chromium.launch.await_args.kwargs['chromium_sandbox'])
        await source.stop()

    async def test_browser_mode_reads_website_text_once(self):
        page=SimpleNamespace(goto=AsyncMock(),wait_for_selector=AsyncMock(),wait_for_timeout=AsyncMock(),
            inner_text=AsyncMock(return_value='My IP 203.0.113.5\nIPPure 系数 12%\nbot 30%\nIP属性\n住宅IP\nIP来源\n原生IP'),close=AsyncMock())
        context=SimpleNamespace(route=AsyncMock(),new_page=AsyncMock(return_value=page),close=AsyncMock())
        source=BrowserSource();source.browser=SimpleNamespace(new_context=AsyncMock(return_value=context))
        with patch.object(source,'start',new=AsyncMock()):result=await source.check('http://127.0.0.1:12345')
        page.goto.assert_awaited_once()
        self.assertEqual(page.goto.await_args.args[0],'https://ippure.com/')
        page.inner_text.assert_awaited_once_with('body')
        self.assertEqual((result['ip'],result['pure_score'],result['bot_score']),('203.0.113.5','12%','30%'))
        self.assertIsNone(result['error'])
        context.close.assert_awaited_once()

    async def test_browser_initialization_failure_aborts_batch_before_switching_nodes(self):
        checker=SimpleNamespace(headless=True,start=AsyncMock(side_effect=BrowserUnavailableError('no browser')),
            clear_cache=Mock(),stop=AsyncMock())
        row={'id':0,'status':'pending','name':'node'}
        state=SimpleNamespace(checker=checker,is_running=True,nodes=[row],events=[],total=1)
        controller=SimpleNamespace(get_proxies=AsyncMock(return_value={'node':{},'GLOBAL':{'type':'Selector','all':['node']}}),set_mode=AsyncMock())
        with patch('routers.api.state',state),patch('routers.api.ClashController',return_value=controller):
            await api._run_serial_check([{'name':'node'}],{'fast_mode':False})
        controller.set_mode.assert_not_awaited()
        self.assertEqual(row['status'],'pending')
        self.assertFalse(state.is_running)
        self.assertEqual(len([e for e in state.events if e['type']=='error']),1)

    async def test_navigation_timeout_and_connection_reset_are_retryable_after_cleanup(self):
        for error in (BrowserWaitTimeout('navigation timeout'),RuntimeError('net::ERR_CONNECTION_RESET')):
            page=SimpleNamespace(goto=AsyncMock(side_effect=error),close=AsyncMock())
            context=SimpleNamespace(route=AsyncMock(),new_page=AsyncMock(return_value=page),close=AsyncMock())
            source=BrowserSource();source.browser=SimpleNamespace(new_context=AsyncMock(return_value=context))
            with patch.object(source,'start',new=AsyncMock()):result=await source.check('http://localhost:1')
            self.assertTrue(result['retryable'])
            self.assertEqual(result['error_kind'],'timeout' if isinstance(error,BrowserWaitTimeout) else 'connection')
            page.close.assert_awaited_once();context.close.assert_awaited_once()

if __name__=='__main__':unittest.main()
