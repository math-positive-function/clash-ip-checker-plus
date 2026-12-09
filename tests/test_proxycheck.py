import asyncio
import copy
import json
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from core.ip_checker import IPChecker
from core.offline_export import checked_config, make_extension
from core.sources.base import failure
from core.sources.proxycheck import API_VERSION, ProxyCheckLookup, ProxyCheckSource

IP = '8.8.8.8'


def response(score=33, status='ok', code=200):
    data = {'status': status, IP: {
        'network': {'type': 'Hosting'},
        'detections': {'risk': score, 'confidence': 100, 'hosting': True},
        'device_estimate': {'address': 9},
    }}
    return SimpleNamespace(status_code=code, json=lambda: copy.deepcopy(data))


class ProxyCheckTests(unittest.IsolatedAsyncioTestCase):
    async def test_exit_discovery_uses_only_the_supplied_route_and_public_ipv4(self):
        from core.sources.base import exit_ipv4
        calls = []
        answers = iter(['2001:4860:4860::8888', IP, '127.0.0.1', '999.1.1.1'])
        class Response:
            status = 200
            async def __aenter__(self): return self
            async def __aexit__(self, *args): pass
            async def text(self): return next(answers)
        class Session:
            def __init__(self, **kwargs): self.options = kwargs
            async def __aenter__(self): return self
            async def __aexit__(self, *args): pass
            def get(self, url, **kwargs):
                calls.append((url, kwargs, self.options))
                return Response()
        with patch('core.sources.base.aiohttp.ClientSession', Session):
            self.assertEqual(await exit_ipv4('http://worker'), IP)
            self.assertIsNone(await exit_ipv4('http://worker'))
        self.assertEqual(len(calls), 4)
        self.assertTrue(all(call[1] == {'proxy': 'http://worker'} and call[2]['trust_env'] is False for call in calls))

    async def test_real_field_layout_zero_and_warning(self):
        lookup = ProxyCheckLookup()
        for score in (0, 33, 100):
            result = lookup._parse(response(score), IP)
            self.assertIsNone(result['error'])
            self.assertEqual(result['score'], score)
            self.assertEqual(result['pure_score'], str(score))
            self.assertEqual(result['shared_users'], 'N/A')
            self.assertNotIn('bot_score', result)
            self.assertEqual(result['ip_src'], '未知')
        result = lookup._parse(response(33, 'warning'), IP)
        self.assertIsNone(result['error'])
        self.assertTrue(result['warning'])

    async def test_missing_wrong_ip_or_invalid_risk_never_becomes_zero(self):
        lookup = ProxyCheckLookup()
        for score in (None, True, '33', float('nan'), float('inf'), -1, 101):
            self.assertEqual(lookup._parse(response(score), IP)['error_kind'], 'parse')
        self.assertEqual(lookup._parse(response(), '1.1.1.1')['error_kind'], 'parse')
        data = response().json()
        del data[IP]['detections']['risk']
        data[IP]['risk'] = 0  # Reject unrelated/sibling fields and confidence as substitutes.
        parsed = lookup._parse(SimpleNamespace(status_code=200, json=lambda: data), IP)
        self.assertEqual(parsed['pure_score'], '❓')
        self.assertTrue(parsed['error'])

    async def test_node_exit_is_queried_explicitly_and_missing_exit_stops(self):
        lookup = ProxyCheckLookup()
        lookup.get = AsyncMock(return_value=lookup._parse(response(), IP))
        source = ProxyCheckSource(lookup)
        with patch('core.sources.proxycheck.exit_ipv4', AsyncMock(return_value=IP)) as exit_ip:
            result = await source.check('http://127.0.0.1:43210')
        exit_ip.assert_awaited_once_with('http://127.0.0.1:43210')
        lookup.get.assert_awaited_once_with(IP)
        self.assertEqual(result['pure_emoji'], '🟡')
        self.assertEqual(result['full_string'], '【🟡 机房】')
        lookup.get.reset_mock()
        with patch('core.sources.proxycheck.exit_ipv4', AsyncMock(return_value=None)):
            result = await source.check('http://127.0.0.1:43210')
        lookup.get.assert_not_awaited()
        self.assertIn('不会使用本机 IP', result['error'])

    async def test_lookup_uses_direct_https_no_environment_or_node_proxy(self):
        created = []
        requests = []
        class Session:
            def __init__(self, **kwargs): created.append(kwargs)
            async def __aenter__(self): return self
            async def __aexit__(self, *args): pass
            async def get(self, url, **kwargs):
                requests.append((url, kwargs))
                return response()
        with patch('core.sources.proxycheck.AsyncSession', Session):
            result = await ProxyCheckLookup('my-private-test-key').get(IP)
        self.assertIsNone(result['error'])
        self.assertFalse(created[0]['trust_env'])
        self.assertNotIn('proxy', created[0])
        self.assertNotIn('proxies', created[0])
        self.assertEqual(requests[0][0], 'https://proxycheck.io/v3/' + IP)
        self.assertEqual(requests[0][1]['params'], {'ver': API_VERSION, 'tag': '0', 'key': 'my-private-test-key'})
        self.assertFalse(requests[0][1]['allow_redirects'])
        self.assertNotIn('my-private-test-key', json.dumps(result))

    async def test_eight_duplicate_exits_share_one_lookup_and_new_round_is_fresh(self):
        lookup = ProxyCheckLookup()
        async def query(ip):
            await asyncio.sleep(.01)
            return lookup._parse(response(), ip)
        lookup._request = AsyncMock(side_effect=query)
        sources = [ProxyCheckSource(lookup) for _ in range(8)]
        with patch('core.sources.proxycheck.exit_ipv4', AsyncMock(return_value=IP)):
            results = await asyncio.gather(*(source.check(f'worker-{i}') for i, source in enumerate(sources)))
        lookup._request.assert_awaited_once_with(IP)
        self.assertTrue(all(r['score'] == 33 and r['ip'] == IP for r in results))
        results[0]['score'] = 1
        self.assertEqual((await lookup.get(IP))['score'], 33)
        lookup.clear()
        await lookup.get(IP)
        self.assertEqual(lookup._request.await_count, 2)

    async def test_kernel_dns_is_reused_without_changing_https_identity_or_query_origin(self):
        from curl_cffi import CurlOpt
        from curl_cffi.curl import ffi
        resolver = AsyncMock(return_value='1.1.1.1')
        lookup = ProxyCheckLookup(resolver=resolver)
        created = []
        requests = []
        class Session:
            def __init__(self, **kwargs):
                mapping = kwargs['curl_options'][CurlOpt.CONNECT_TO]
                created.append((kwargs['trust_env'], ffi.string(mapping.data).decode()))
                self.options = kwargs
            async def __aenter__(self): return self
            async def __aexit__(self, *args): pass
            async def get(self, url, **kwargs):
                self.assert_identity = (url, kwargs)
                requests.append((url, kwargs))
                data = response().json()
                ip = url.rsplit('/', 1)[1]
                data[ip] = data.pop(IP)
                return SimpleNamespace(status_code=200, json=lambda: data)
        with patch('core.sources.proxycheck.AsyncSession', Session):
            results = await asyncio.gather(lookup.get(IP), lookup.get('9.9.9.9'))
        resolver.assert_awaited_once_with('proxycheck.io')
        self.assertTrue(all(not r['error'] for r in results))
        self.assertEqual(created, [(False, 'proxycheck.io:443:1.1.1.1:443')] * 2)
        self.assertTrue(all(url.startswith('https://proxycheck.io/v3/') and not opts.get('allow_redirects') and 'proxy' not in opts for url, opts in requests))
        resolver.return_value = '2001:4860:4860::8888'
        lookup.clear()
        with patch('core.sources.proxycheck.AsyncSession', side_effect=AssertionError('must not query with invalid DNS')):
            result = await lookup.get(IP)
        self.assertEqual(result['error_kind'], 'dns')

    async def test_denials_stop_further_round_queries_and_are_not_retried(self):
        for code in (401, 403, 429):
            result = ProxyCheckLookup()._parse(response(code=code), IP)
            self.assertEqual(result['error_kind'], 'quota')
            self.assertFalse(result['retryable'])
        lookup = ProxyCheckLookup()
        lookup._request = AsyncMock(return_value=lookup._parse(response(status='denied'), IP))
        await lookup.get(IP)
        second = await lookup.get('1.1.1.1')
        lookup._request.assert_awaited_once()
        self.assertEqual(second['ip'], '1.1.1.1')
        self.assertEqual(second['error_kind'], 'quota')
        checker = IPChecker(proxycheck_lookup=lookup)
        with patch('core.sources.proxycheck.exit_ipv4', AsyncMock(return_value=IP)):
            result = await checker.check_fast('worker', 'proxycheck', False)
        self.assertEqual(result['source_details']['proxycheck']['attempts'], 1)

    async def test_key_is_redacted_before_truncation_in_request_and_api_errors(self):
        from urllib.parse import quote
        key = 'secret with / symbols?'
        lookup = ProxyCheckLookup(key)
        class Session:
            def __init__(self, **kwargs): pass
            async def __aenter__(self): return self
            async def __aexit__(self, *args): pass
            async def get(self, *args, **kwargs):
                raise RuntimeError('URL ?key=' + quote(key, safe='') + ' ' + 'x' * 300)
        with patch('core.sources.proxycheck.AsyncSession', Session):
            result = await lookup.get(IP)
        text = json.dumps(result, ensure_ascii=False)
        self.assertNotIn(key, text)
        self.assertNotIn(quote(key, safe=''), text)
        self.assertIn('已隐藏密钥', text)
        data = {'status': 'denied', 'message': key}
        result = lookup._parse(SimpleNamespace(status_code=200, json=lambda: data), IP)
        self.assertNotIn(key, result['error'])

    async def test_cancellation_closes_session_and_releases_duplicate_lock(self):
        entered = asyncio.Event()
        closed = asyncio.Event()
        class Session:
            def __init__(self, **kwargs): pass
            async def __aenter__(self): return self
            async def __aexit__(self, *args): closed.set()
            async def get(self, *args, **kwargs):
                entered.set()
                await asyncio.Event().wait()
        lookup = ProxyCheckLookup()
        with patch('core.sources.proxycheck.AsyncSession', Session):
            task = asyncio.create_task(lookup.get(IP))
            await entered.wait()
            task.cancel()
            with self.assertRaises(asyncio.CancelledError): await task
        self.assertTrue(closed.is_set())
        self.assertFalse(lookup.locks[IP].locked())
        self.assertEqual(lookup.cache, {})

    async def test_proxycheck_primary_and_ippure_backup_preserve_score_origin(self):
        checker = IPChecker()
        checker.proxycheck.check = AsyncMock(return_value=checker.proxycheck.lookup._parse(response(), IP))
        checker.ippure.check = AsyncMock(return_value=failure('ippure', 'TLS'))
        checker.ping0.check = AsyncMock(side_effect=AssertionError('unexpected third source'))
        result = await checker.check_fast('node', 'proxycheck', True)
        self.assertEqual((result['source'], result['ip'], result['pure_score']), ('proxycheck', IP, '33'))
        self.assertEqual(set(result['source_details']), {'proxycheck', 'ippure'})
        checker.proxycheck.check = AsyncMock(return_value=failure('proxycheck', 'quota'))
        checker.ippure.check = AsyncMock(return_value={'source': 'ippure', 'ip': '1.1.1.1', 'pure_score': '79%', 'error': None})
        result = await checker.check_fast('node', 'proxycheck', True)
        self.assertEqual((result['source'], result['ip'], result['pure_score']), ('ippure', '1.1.1.1', '79%'))

    async def test_export_uses_points_and_replaces_previous_percent_groups(self):
        from test_offline import sample
        document, nodes = sample()
        for node in nodes:
            node['name'] = node['original_name']
            node['source'] = 'proxycheck'
        config = checked_config(document, nodes, 30)
        self.assertIn('<30分', config['proxy-groups'][0]['name'])
        self.assertEqual(config['proxy-groups'][0]['proxies'], [node['name'] for node in nodes[:3]])
        self.assertEqual(checked_config(config, nodes, 30), config)
        script = make_extension(nodes, threshold=30)
        self.assertIn('<30分', script)
        self.assertIn('"proxycheck"', script)


if __name__ == '__main__':
    unittest.main()
