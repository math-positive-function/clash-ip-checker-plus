"""Official explicit-IP APIs. Exit discovery uses the node; API calls use the backend."""
import asyncio
import copy
import ipaddress
import math
from urllib.parse import quote, quote_plus

from curl_cffi import CurlOpt
from curl_cffi.curl import lib
from curl_cffi.requests import AsyncSession

from .base import BaseCheckSource, REQUEST_TIMEOUT, exit_ipv4, failure, request_failure

API_SOURCES = ('ipqs', 'scamalytics')
SOURCE_NAMES = {'ipqs': 'IPQS', 'scamalytics': 'Scamalytics'}
# IP-only scoring, identical for every node. Do not pretend each IP is a mobile user.
IPQS_OPTIONS = {'strictness': 0, 'allow_public_access_points': True, 'lighter_penalties': False, 'fast': False}


def configuration_error(config):
    if not config.get('fast_mode', True):
        return ''
    source = config.get('source', 'ippure')
    if source not in ('ippure', 'ping0', *API_SOURCES):
        return '不支持的检测源，请重新选择 IPPure、Ping0、IPQS 或 Scamalytics'
    if source == 'ipqs' and not str(config.get('ipqs_key') or '').strip():
        return 'IPQS 批量检测需要 API 密钥；请注册账号并在本页填写密钥，网页登录不会自动授权本程序'
    if source == 'scamalytics':
        if not str(config.get('scamalytics_username') or '').strip() or not str(config.get('scamalytics_key') or '').strip():
            return 'Scamalytics 批量检测需要 API 用户名和密钥，请在本页填写'
        if config.get('scamalytics_region', 'eu') not in ('eu', 'us'):
            return '请选择账户分配的 Scamalytics API 区域（EU/api12 或 US/api11）'
    return ''


def make_reputation_lookups(config=None, resolver=None):
    return {name: ReputationLookup(name, config or {}, resolver) for name in API_SOURCES}


class ReputationLookup:
    """Per-source, per-round cache shared by workers; credentials never enter results."""
    def __init__(self, source, config=None, resolver=None):
        if source not in API_SOURCES:
            raise ValueError('不支持的 IP 信誉 API')
        config = config or {}
        self.source = source
        self.name = SOURCE_NAMES[source]
        self.api_key = str(config.get(source + '_key') or '').strip()
        self.username = str(config.get('scamalytics_username') or '').strip() if source == 'scamalytics' else ''
        self.region = config.get('scamalytics_region', 'eu')
        self.resolver = resolver
        self.config_error = configuration_error({**config, 'fast_mode': True, 'source': source})
        self.host = 'www.ipqualityscore.com' if source == 'ipqs' else ('api11.scamalytics.com' if self.region == 'us' else 'api12.scamalytics.com')
        self.clear()

    def clear(self):
        self.cache = {}
        self.locks = {}
        self.blocked = None
        self.api_address = None
        self.dns_lock = asyncio.Lock()

    def _redact(self, message, limit=220):
        text = str(message)
        for secret in (self.api_key,):
            if secret:
                for encoded in (secret, quote(secret, safe=''), quote_plus(secret)):
                    text = text.replace(encoded, '[已隐藏凭据]')
        if self.username:
            for encoded in (self.username, quote(self.username, safe='')):
                text = text.replace('/v3/' + encoded, '/v3/[已隐藏用户]')
        return text[:limit]

    def _group(self, title, pairs):
        def display(value):
            if isinstance(value, str) and value.startswith('PREMIUM FIELD'):
                return '当前套餐未提供'
            if value is None or value == '':
                return '未提供'
            if isinstance(value, bool):
                return '是' if value else '否'
            if not isinstance(value, (str, int, float)):
                return '未提供'
            return self._redact(value, 180)
        return {'title': title, 'items': [{'label': label, 'value': display(value)} for label, value in pairs]}

    def _api_failure(self, message):
        message = self._redact(message)
        lower = message.lower()
        kind = 'auth' if any(word in lower for word in ('key', 'unauthor', 'permission', 'credential', 'subscription')) else 'quota' if any(word in lower for word in ('quota', 'credit', 'limit', 'exceed')) else 'source'
        return failure(self.source, f'{self.name} 查询失败：{message}', kind=kind)

    def _parse(self, response, ip):
        status = response.status_code
        if status in (401, 403, 429):
            return failure(self.source, f'{self.name} HTTP {status}：认证、权限或额度受限，本轮停止请求该源；请检查账户和 API 配置', kind='quota' if status == 429 else 'auth')
        if status != 200:
            return failure(self.source, f'{self.name} HTTP {status}', retryable=status in (500, 502, 503, 504))
        try:
            data = response.json()
            if not isinstance(data, dict):
                raise ValueError('响应不是对象')
            if self.source == 'ipqs':
                if data.get('success') is not True:
                    message = str(data.get('message') or data.get('errors') or 'success 不为 true')
                    if data.get('request_id'):
                        message += '；查询编号：' + str(data['request_id'])[:80]
                    return self._api_failure(message)
                returned_ip = data.get('IP') or data.get('ip')
                if returned_ip and returned_ip != ip:
                    raise ValueError('响应 IP 与所查询出口不同')
                score = data.get('fraud_score')
                attr, groups = self._ipqs_details(data)
            else:
                record = data.get('scamalytics')
                if not isinstance(record, dict) or record.get('status') != 'ok':
                    return self._api_failure((record.get('error') if isinstance(record, dict) else data.get('error')) or '缺少有效 scamalytics 记录')
                if record.get('mode') != 'live':
                    raise ValueError('返回测试数据而非 live 检测结果，不能用作节点评分')
                if record.get('ip') != ip:
                    raise ValueError('响应 IP 与所查询出口不同')
                score = record.get('scamalytics_score')
                attr, groups = self._scamalytics_details(record, data.get('external_datasources'))
            if isinstance(score, bool) or not isinstance(score, (int, float)) or not math.isfinite(score) or not 0 <= score <= 100:
                raise ValueError('缺少有效风险评分，不能当作 0 分')
            groups = [group for group in groups if any(item['value'] not in ('未提供', '当前套餐未提供') for item in group['items'])]
            return {'source': self.source, 'ip': ip, 'score': score, 'pure_score': str(score),
                    'shared_users': 'N/A', 'ip_attr': attr, 'ip_src': '未知', 'error': None,
                    'report_details': groups}
        except Exception as error:
            return failure(self.source, f'{self.name} 数据无效：{self._redact(error)}', kind='parse')

    def _ipqs_details(self, data):
        attr = {'Residential': '住宅', 'Data Center': '机房', 'Mobile': '移动', 'Corporate': '企业', 'Education': '教育'}.get(data.get('connection_type'), '未知')
        fields = [
            ('网络信息', [('国家', 'country_code'), ('地区', 'region'), ('城市', 'city'), ('ISP', 'ISP'), ('组织', 'organization'), ('ASN', 'ASN'), ('网络类型', 'connection_type')]),
            ('代理识别', [('代理', 'proxy'), ('VPN', 'vpn'), ('活跃 VPN', 'active_vpn'), ('Tor', 'tor'), ('活跃 Tor', 'active_tor'), ('共享连接', 'shared_connection'), ('动态连接', 'dynamic_connection')]),
            ('滥用记录', [('近期滥用', 'recent_abuse'), ('滥用频率', 'abuse_velocity'), ('机器人滥用活动', 'bot_status'), ('长期频繁滥用', 'frequent_abuser'), ('高风险攻击', 'high_risk_attacks')]),
        ]
        groups = [self._group(title, [(label, data.get(key)) for label, key in entries]) for title, entries in fields]
        groups.append(self._group('评分设置', [('检测严格程度', IPQS_OPTIONS['strictness']), ('允许公共接入网络', True), ('降低惩罚', False), ('快速精简检测', False), ('范围', '只评估 IP，未提交浏览器、设备或交易资料')]))
        return attr, groups

    def _scamalytics_details(self, record, external):
        external = external if isinstance(external, dict) else {}
        def section(name):
            value = external.get(name)
            return value if isinstance(value, dict) else {}
        proxy = record.get('scamalytics_proxy') or {}
        proxy = proxy if isinstance(proxy, dict) else {}
        lite, maxmind, ipinfo, x4b = (section(name) for name in ('ip2proxy_lite', 'maxmind_geolite2', 'ipinfo', 'x4bnet'))
        attr = '机房' if proxy.get('is_datacenter') is True else '未知'
        groups = [
            self._group('风险概况', [('IP 风险等级', record.get('scamalytics_risk')), ('运营商风险分（独立指标）', record.get('scamalytics_isp_score')), ('运营商风险等级', record.get('scamalytics_isp_risk')), ('ISP', record.get('scamalytics_isp')), ('组织', record.get('scamalytics_org'))]),
            self._group('代理识别', [('机房（Scamalytics）', proxy.get('is_datacenter')), ('VPN（Scamalytics）', proxy.get('is_vpn')), ('住宅代理', proxy.get('is_resproxy')), ('机房（x4bnet）', x4b.get('is_datacenter')), ('VPN（x4bnet）', x4b.get('is_vpn')), ('Tor（x4bnet）', x4b.get('is_tor')), ('iCloud Private Relay', proxy.get('is_apple_icloud_private_relay')), ('Google 网络', proxy.get('is_google')), ('Amazon AWS', proxy.get('is_amazon_aws'))]),
            self._group('黑名单', [('外部黑名单综合', record.get('is_blacklisted_external')), ('FireHOL 近 1 日', section('firehol').get('ip_blacklisted_1day')), ('FireHOL 近 30 日', section('firehol').get('ip_blacklisted_30')), ('IPsum 命中', section('ipsum').get('ip_blacklisted')), ('IPsum 黑名单数量', section('ipsum').get('num_blacklists')), ('Spamhaus DROP', section('spamhaus_drop').get('ip_blacklisted')), ('ip2proxy_lite 黑名单', lite.get('ip_blacklisted')), ('垃圾邮件机器人（x4bnet）', x4b.get('is_blacklisted_spambot'))]),
        ]
        for name, data in (('MaxMind 网络与位置', maxmind), ('IPinfo 网络与位置', ipinfo), ('ip2proxy_lite 网络与位置', lite), ('DBIP 网络与位置', section('dbip'))):
            groups.append(self._group(name, [(label, data.get(key)) for label, key in [('国家', 'ip_country_name'), ('地区', 'ip_state_name'), ('城市', 'ip_city'), ('ASN', 'asn'), ('网络组织', 'as_name'), ('ISP', 'isp_name')]]))
        return attr, groups

    async def _request(self, ip):
        mapping = None
        if self.resolver:
            try:
                async with self.dns_lock:
                    if not self.api_address:
                        address = ipaddress.ip_address(await self.resolver(self.host))
                        if address.version != 4 or not address.is_global:
                            raise ValueError('没有有效的公网 IPv4')
                        self.api_address = str(address)
                mapping = BaseCheckSource._mapping(self.host, self.api_address)
            except Exception as error:
                return failure(self.source, f'{self.name} IPv4 入口解析失败：{self._redact(error)}', kind='dns')
        try:
            options = {CurlOpt.CONNECT_TO: mapping} if mapping is not None else {}
            async with AsyncSession(impersonate='chrome', timeout=REQUEST_TIMEOUT, trust_env=False, curl_options=options) as session:
                if self.source == 'ipqs':
                    response = await session.post('https://' + self.host + '/api/json/ip/', headers={'ipqs-key': self.api_key}, json={'ip': ip, **IPQS_OPTIONS}, allow_redirects=False)
                else:
                    response = await session.get('https://' + self.host + '/v3/' + quote(self.username, safe=''), params={'key': self.api_key, 'ip': ip}, allow_redirects=False)
                return self._parse(response, ip)
        except Exception as error:
            safe_error = RuntimeError(self._redact(error))
            safe_error.code = getattr(error, 'code', None)
            return request_failure(self.source, safe_error)
        finally:
            if mapping is not None:
                lib.curl_slist_free_all(mapping)

    async def get(self, ip):
        if self.config_error:
            return failure(self.source, self.config_error, kind='auth')
        address = ipaddress.ip_address(ip)
        if address.version != 4 or not address.is_global:
            return failure(self.source, '没有有效的公网出口 IPv4', kind='parse')
        ip = str(address)
        async with self.locks.setdefault(ip, asyncio.Lock()):
            if ip in self.cache:
                return copy.deepcopy(self.cache[ip])
            if self.blocked:
                return {**self.blocked, 'ip': ip}
            result = {**await self._request(ip), 'ip': ip}
            if not result.get('error'):
                self.cache[ip] = copy.deepcopy(result)
            elif result.get('error_kind') in ('quota', 'auth'):
                self.blocked = dict(result)
            return result


class ReputationSource(BaseCheckSource):
    def __init__(self, lookup):
        super().__init__()
        self.lookup = lookup

    async def check(self, proxy=None):
        if self.lookup.config_error:
            return failure(self.lookup.source, self.lookup.config_error, kind='auth')
        ip = await exit_ipv4(proxy)
        if not ip:
            return failure(self.lookup.source, '无法经过该节点取得公网出口 IPv4，未查询风控；不会使用本机 IP 代替', kind='connection', retryable=True)
        result = await self.lookup.get(ip)
        if result.get('error'):
            return result
        emoji = self.get_emoji(result['pure_score'])
        return {**result, 'pure_emoji': emoji, 'shared_emoji': '', 'full_string': f"【{emoji} {result['ip_attr']}】"}
