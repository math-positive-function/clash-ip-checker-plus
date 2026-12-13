"""XBuding's own IPv4 exit report. Only its risk coefficient drives grouping."""
import ipaddress

from .base import BaseCheckSource, failure


def percentage(value):
    return type(value) in (int, float) and 0 <= value <= 100


def as_dict(value):
    return value if isinstance(value, dict) else {}


class XBudingSource(BaseCheckSource):
    async def check(self, proxy=None):
        return await self._check_api('xbuding', 'ip.xbuding.com', 'https://ip.xbuding.com/api/ip', proxy)

    def _parse(self, response):
        if response.status_code != 200:
            return failure('xbuding', f'HTTP {response.status_code}',
                           retryable=response.status_code in (502, 503, 504))
        try:
            data = as_dict(response.json())
        except ValueError:
            return failure('xbuding', '未返回 JSON 报告，网站可能要求验证', kind='parse')
        report = as_dict(data.get('report'))
        if data.get('ok') is not True or not report:
            return failure('xbuding', '未取得有效的 XBuding 报告', kind='parse')
        try:
            address = ipaddress.ip_address(str(report.get('ip', '')))
        except ValueError:
            return failure('xbuding', '报告缺少有效出口 IP', kind='parse')
        if address.version != 4:
            return {**failure('xbuding', '出口不是 IPv4，未计入评分', kind='ipv6'), 'ip': str(address)}
        risk = report.get('riskScore')
        if not percentage(risk):
            return {**failure('xbuding', '报告缺少有效风险系数', kind='parse'), 'ip': str(address)}

        native = report.get('isNative')
        origin = '原生' if native is True else '广播' if native is False else '未知'
        attr = {'datacenter': '机房', 'hosting': '机房', 'residential': '住宅',
                'mobile': '移动', 'business': '企业', 'education': '教育网'}.get(str(report.get('ipType')), '未知')
        ratios = as_dict(report.get('botRatio'))
        bot, human = ratios.get('botPct'), ratios.get('humanPct')
        bot_text = f'{bot}%' if percentage(bot) else 'N/A'
        human_text = f'{human}%' if percentage(human) else 'N/A'
        flags = as_dict(report.get('flags'))
        dnsbl = as_dict(report.get('dnsbl'))
        hits, total = dnsbl.get('listed'), dnsbl.get('checked')
        details = {key: report[key] for key in ('asn', 'org', 'countryCode', 'city', 'ipType')
                   if isinstance(report.get(key), str)}
        if type(hits) is int and type(total) is int and 0 <= hits <= total and total > 0:
            details['dnsbl'] = f'{hits}/{total}'
        details['flags'] = [label for key, label in [('isProxy', '代理'), ('isVpn', 'VPN'),
                             ('isTor', 'Tor'), ('isAbuser', '滥用')] if flags.get(key) is True]
        if flags.get('isProxy') is False:
            details['flags'].append('非代理')
        details['cached'] = report.get('cached') is True
        emoji = self.get_emoji(f'{risk}%')
        bot_emoji = self.get_emoji(bot_text) if percentage(bot) else ''
        return {
            'ip': str(address), 'source': 'xbuding', 'error': None,
            'score': risk, 'pure_score': f'{risk}%', 'purity': round(100 - risk, 6),
            'ip_attr': attr, 'ip_src': origin, 'bot_score': bot_text, 'human_score': human_text,
            'report': details, 'pure_emoji': emoji, 'bot_emoji': bot_emoji,
            'full_string': f'【{emoji}{bot_emoji} {attr}|{origin}】',
        }
