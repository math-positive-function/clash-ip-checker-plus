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
from core.sources.base import exit_ipv4, failure
from core.sources.reputation import (API_SOURCES, IPQS_OPTIONS, ReputationLookup,
                                     ReputationSource, configuration_error, make_reputation_lookups)

IP = '8.8.8.8'
CONFIG = {'ipqs_key': 'private-test-key', 'scamalytics_username': 'test-user',
          'scamalytics_key': 'private-test-key', 'scamalytics_region': 'eu'}


def payload(source, score=12, ip=IP):
    if source == 'ipqs':
        return {'success': True, 'fraud_score': score, 'connection_type': 'Data Center',
                'proxy': True, 'vpn': False, 'recent_abuse': False, 'ASN': 123,
                'ISP': 'Example Network', 'country_code': 'US', 'abuse_velocity': 'none'}
    return {'scamalytics': {'status': 'ok', 'mode': 'live', 'ip': ip,
                           'scamalytics_score': score, 'scamalytics_isp_score': 85,
                           'scamalytics_risk': 'low', 'scamalytics_isp': 'PREMIUM FIELD - upgrade to view',
                           'scamalytics_proxy': {'is_datacenter': True, 'is_vpn': False, 'is_resproxy': None},
                           'is_blacklisted_external': False},
            'external_datasources': {'maxmind_geolite2': {'asn': '123', 'ip_country_name': 'United States'},
                                    'firehol': {'ip_blacklisted_1day': False},
                                    'ipsum': {'num_blacklists': 0}, 'dbip': 'PREMIUM FIELD - upgrade to view'}}


def response(data, code=200):
    return SimpleNamespace(status_code=code, json=lambda: copy.deepcopy(data))


def lookup(source):
    return ReputationLookup(source, CONFIG)


class ReputationTests(unittest.IsolatedAsyncioTestCase):
    async def test_missing_credentials_stop_before_exit_or_http_request(self):
        for name in API_SOURCES:
            source = ReputationSource(ReputationLookup(name))
            with patch('core.sources.reputation.exit_ipv4', AsyncMock()) as exit_ip:
                result = await source.check('http://worker')
            exit_ip.assert_not_awaited()
            self.assertEqual(result['error_kind'], 'auth')
            self.assertFalse(result['retryable'])
        self.assertEqual(configuration_error({'source': 'ippure'}), '')
        self.assertEqual(configuration_error({'source': 'scamalytics', 'fast_mode': False}), '')
        self.assertTrue(configuration_error({**CONFIG, 'source': 'scamalytics', 'scamalytics_region': 'arbitrary-host'}))
        self.assertTrue(configuration_error({'source': 'unsupported-source'}))

    async def test_provider_scores_zero_precision_and_invalid_values(self):
        for name in API_SOURCES:
            client = lookup(name)
            for score in (0, 100, 19.9999999):
                result = client._parse(response(payload(name, score)), IP)
                self.assertIsNone(result['error'])
                self.assertEqual(float(result['pure_score']), score)
                self.assertEqual(result['shared_users'], 'N/A')
                self.assertEqual(result['ip_src'], '未知')
                self.assertNotIn('bot_score', result)
            for score in (None, True, '12', -1, 101, float('nan'), float('inf')):
                result = client._parse(response(payload(name, score)), IP)
                self.assertEqual(result['error_kind'], 'parse')
                self.assertEqual(result['pure_score'], '❓')

    async def test_scamalytics_requires_live_matching_ip_and_never_uses_isp_score(self):
        client = lookup('scamalytics')
        for updates in ({'mode': 'test'}, {'ip': '1.1.1.1'}, {'scamalytics_score': None}):
            data = payload('scamalytics')
            data['scamalytics'].update(updates)
            self.assertTrue(client._parse(response(data), IP)['error'])
        data = payload('ipqs')
        data['IP'] = '1.1.1.1'
        self.assertTrue(lookup('ipqs')._parse(response(data), IP)['error'])

    async def test_details_preserve_false_unknown_and_premium_without_raw_response(self):
        data = payload('scamalytics')
        data['echoed_secret'] = CONFIG['scamalytics_key']
        result = lookup('scamalytics')._parse(response(data), IP)
        self.assertTrue(all(any(item['value'] not in ('未提供', '当前套餐未提供') for item in group['items']) for group in result['report_details']))
        fields = {item['label']: item['value'] for group in result['report_details'] for item in group['items']}
        self.assertEqual(fields['住宅代理'], '未提供')
        self.assertEqual(fields['VPN（Scamalytics）'], '否')
        self.assertEqual(fields['机房（Scamalytics）'], '是')
        overview = {item['label']: item['value'] for item in result['report_details'][0]['items']}
        self.assertEqual(overview['ISP'], '当前套餐未提供')
        self.assertEqual(fields['运营商风险分（独立指标）'], '85')
        self.assertEqual(fields['IPsum 黑名单数量'], '0')
        self.assertNotIn(CONFIG['scamalytics_key'], json.dumps(result))
        self.assertEqual(result['score'], 12)
        for record in (None, {}, 'PREMIUM FIELD - upgrade to view'):
            data['external_datasources'] = record
            self.assertIsNone(lookup('scamalytics')._parse(response(data), IP)['error'])

    async def test_eight_workers_share_one_lookup_and_new_round_clears_cache(self):
        for name in API_SOURCES:
            client = lookup(name)
            async def query(ip):
                await asyncio.sleep(.01)
                return client._parse(response(payload(name)), ip)
            client._request = AsyncMock(side_effect=query)
            with patch('core.sources.reputation.exit_ipv4', AsyncMock(return_value=IP)):
                results = await asyncio.gather(*(ReputationSource(client).check(f'worker-{i}') for i in range(8)))
            client._request.assert_awaited_once_with(IP)
            self.assertTrue(all(r['score'] == 12 for r in results))
            results[0]['report_details'][0]['items'][0]['value'] = 'mutated'
            cached = await client.get(IP)
            self.assertNotEqual(cached['report_details'][0]['items'][0]['value'], 'mutated')
            client.clear()
            await client.get(IP)
            self.assertEqual(client._request.await_count, 2)

    async def test_api_calls_have_expected_auth_and_fixed_endpoint_without_worker_proxy(self):
        calls = []
        sessions = []
        class Session:
            def __init__(self, **kwargs): sessions.append(kwargs)
            async def __aenter__(self): return self
            async def __aexit__(self, *args): pass
            async def post(self, url, **kwargs):
                calls.append(('POST', url, kwargs))
                return response(payload('ipqs'))
            async def get(self, url, **kwargs):
                calls.append(('GET', url, kwargs))
                return response(payload('scamalytics'))
        with patch('core.sources.reputation.AsyncSession', Session):
            for name in API_SOURCES:
                source = ReputationSource(lookup(name))
                with patch('core.sources.reputation.exit_ipv4', AsyncMock(return_value=IP)) as exit_ip:
                    result = await source.check('http://127.0.0.1:43210')
                exit_ip.assert_awaited_once_with('http://127.0.0.1:43210')
                self.assertIsNone(result['error'])
            await ReputationLookup('scamalytics', {**CONFIG, 'scamalytics_region': 'us'}).get(IP)
        self.assertEqual(calls[0], ('POST', 'https://www.ipqualityscore.com/api/json/ip/',
                                   {'headers': {'ipqs-key': CONFIG['ipqs_key']}, 'json': {'ip': IP, **IPQS_OPTIONS}, 'allow_redirects': False}))
        self.assertEqual(calls[1][1], 'https://api12.scamalytics.com/v3/test-user')
        self.assertEqual(calls[1][2]['params'], {'key': CONFIG['scamalytics_key'], 'ip': IP})
        self.assertEqual(calls[2][1], 'https://api11.scamalytics.com/v3/test-user')
        self.assertTrue(all(not options['trust_env'] and 'proxy' not in options and 'proxies' not in options for options in sessions))

    async def test_kernel_dns_is_cached_and_keeps_https_host(self):
        from curl_cffi import CurlOpt
        from curl_cffi.curl import ffi
        resolver = AsyncMock(return_value='1.1.1.1')
        client = ReputationLookup('ipqs', CONFIG, resolver)
        mappings = []
        class Session:
            def __init__(self, **kwargs): mappings.append(ffi.string(kwargs['curl_options'][CurlOpt.CONNECT_TO].data).decode())
            async def __aenter__(self): return self
            async def __aexit__(self, *args): pass
            async def post(self, url, **kwargs): return response(payload('ipqs'))
        with patch('core.sources.reputation.AsyncSession', Session):
            await asyncio.gather(client.get(IP), client.get('9.9.9.9'))
        resolver.assert_awaited_once_with('www.ipqualityscore.com')
        self.assertEqual(mappings, ['www.ipqualityscore.com:443:1.1.1.1:443'] * 2)
        client.clear()
        resolver.return_value = '2001:4860:4860::8888'
        with patch('core.sources.reputation.AsyncSession', side_effect=AssertionError('invalid DNS')):
            self.assertEqual((await client.get(IP))['error_kind'], 'dns')

    async def test_auth_quota_and_api_errors_are_not_scores_or_retried(self):
        for name in API_SOURCES:
            client = lookup(name)
            for code in (401, 403, 429):
                result = client._parse(response({}, code), IP)
                self.assertTrue(result['error'])
                self.assertFalse(result['retryable'])
            self.assertTrue(client._parse(response({}, 503), IP)['retryable'])
            error_data = {'success': False, 'message': 'Credits exhausted'} if name == 'ipqs' else {'scamalytics': {'status': 'error', 'error': 'excess-limit: credits exhausted'}}
            client._request = AsyncMock(return_value=client._parse(response(error_data), IP))
            await client.get(IP)
            result = await client.get('1.1.1.1')
            client._request.assert_awaited_once()
            self.assertEqual(result['error_kind'], 'quota')
            self.assertEqual(result['ip'], '1.1.1.1')

    async def test_secret_redaction_precedes_truncation_and_cancel_releases_lock(self):
        from urllib.parse import quote
        key = 'private key / with?symbols'
        client = ReputationLookup('scamalytics', {**CONFIG, 'scamalytics_key': key})
        entered, closed = asyncio.Event(), asyncio.Event()
        class Session:
            def __init__(self, **kwargs): pass
            async def __aenter__(self): return self
            async def __aexit__(self, *args): closed.set()
            async def get(self, url, **kwargs):
                entered.set()
                await asyncio.Event().wait()
        with patch('core.sources.reputation.AsyncSession', Session):
            task = asyncio.create_task(client.get(IP))
            await entered.wait()
            task.cancel()
            with self.assertRaises(asyncio.CancelledError): await task
        self.assertTrue(closed.is_set())
        self.assertFalse(client.locks[IP].locked())
        async def broken(*args, **kwargs):
            raise RuntimeError('https://api12.scamalytics.com/v3/test-user?key=' + quote(key, safe='') + ' ' + 'x' * 300)
        Session.get = broken
        with patch('core.sources.reputation.AsyncSession', Session):
            result = await client.get(IP)
        text = json.dumps(result, ensure_ascii=False)
        self.assertNotIn(key, text)
        self.assertNotIn(quote(key, safe=''), text)
        self.assertNotIn('test-user', text)
        self.assertIn('已隐藏', text)

    async def test_source_failure_never_substitutes_backend_ip_or_other_metric(self):
        source = ReputationSource(lookup('scamalytics'))
        source.lookup.get = AsyncMock()
        with patch('core.sources.reputation.exit_ipv4', AsyncMock(return_value=None)):
            result = await source.check('http://worker')
        source.lookup.get.assert_not_awaited()
        self.assertIn('不会使用本机 IP', result['error'])
        checker = IPChecker(reputation_lookups=make_reputation_lookups(CONFIG))
        checker.ipqs.check = AsyncMock(return_value=lookup('ipqs')._parse(response(payload('ipqs')), IP))
        checker.ippure.check = AsyncMock(return_value=failure('ippure', 'TLS'))
        result = await checker.check_fast('worker', 'ipqs', True)
        self.assertEqual(result['source'], 'ipqs')
        self.assertEqual(set(result['source_details']), {'ipqs', 'ippure'})
        self.assertTrue(result['report_details'])

    async def test_exit_discovery_only_accepts_public_ipv4_from_supplied_route(self):
        calls, answers = [], iter(['2001:4860:4860::8888', IP, '127.0.0.1', '999.1.1.1'])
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
                calls.append((kwargs, self.options))
                return Response()
        with patch('core.sources.base.aiohttp.ClientSession', Session):
            self.assertEqual(await exit_ipv4('http://worker'), IP)
            self.assertIsNone(await exit_ipv4('http://worker'))
        self.assertEqual(len(calls), 4)
        self.assertTrue(all(options == {'proxy': 'http://worker'} and not session['trust_env'] for options, session in calls))

    async def test_missing_credentials_are_rejected_before_clearing_old_results(self):
        from state import state
        from routers import api
        from schemas import StartRequest
        from fastapi import HTTPException
        snapshot = state.__dict__.copy()
        try:
            state.is_running, state.task = False, None
            state.nodes = [{'id': 42, 'risk': '12%'}]
            for name in API_SOURCES:
                with patch('routers.api.ParallelRuntime') as runtime:
                    with self.assertRaises(HTTPException) as error:
                        await api.start_check(StartRequest(yaml_content='not yet parsed', config={'source': name}))
                self.assertEqual(error.exception.status_code, 400)
                self.assertEqual(state.nodes[0]['id'], 42)
                runtime.assert_not_called()
        finally:
            state.__dict__.clear()
            state.__dict__.update(snapshot)

    async def test_export_keeps_point_units_and_excludes_account_and_report_payload(self):
        from test_offline import sample
        from core.offline_export import checked_config, make_extension
        doc, nodes = sample()
        for node in nodes:
            node.update(name=node['original_name'], source='scamalytics', report_details=[{'private': 'must-not-export-detail'}])
        config = checked_config(doc, nodes, 30)
        self.assertIn('<30分', config['proxy-groups'][0]['name'])
        self.assertEqual(checked_config(config, nodes, 30), config)
        script = make_extension(nodes, threshold=30)
        self.assertIn('<30分', script)
        self.assertNotIn('must-not-export-detail', script)
        self.assertNotIn('must-not-export-detail', json.dumps(config))


if __name__ == '__main__':
    unittest.main()
