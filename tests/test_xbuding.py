import unittest
from unittest.mock import Mock

from core.offline_export import bucket, make_extension
from core.parallel_batch import node_result
from core.sources.xbuding import XBudingSource


class XBudingTests(unittest.TestCase):
    def parse(self, **fields):
        report = {'ip': '203.0.113.10', 'riskScore': 26, 'ipType': 'datacenter',
                  'isNative': True, 'botRatio': {'humanPct': 57.74, 'botPct': 42.26},
                  'dnsbl': {'listed': 0, 'checked': 6}, 'flags': {'isProxy': False}, **fields}
        response = Mock(status_code=200)
        response.json.return_value = {'ok': True, 'report': report}
        return XBudingSource()._parse(response)

    def test_risk_drives_export_and_purity_is_display_only(self):
        row = node_result(1, {'name': 'test'}, self.parse(), 'xbuding')
        self.assertEqual((row['risk'], row['purity'], row['human'], row['bot']), ('26%', 74, '57.74%', '42.26%'))
        self.assertEqual((row['type'], row['native'], row['report']['dnsbl']), ('机房', '原生', '0/6'))
        self.assertIn('非代理', row['report']['flags'])
        self.assertEqual(bucket(row, 26), 'daily')
        self.assertEqual(bucket(row, 27), 'clean')
        self.assertIn('"source":"xbuding"', make_extension([row]))

    def test_missing_is_distinct_from_zero_and_invalid_reports_fail(self):
        for invalid in (None, False, '0', -1, 101, float('nan')):
            self.assertTrue(self.parse(riskScore=invalid)['error'])
        for risk in (0, 100):
            result = self.parse(riskScore=risk, botRatio=None, isNative=None, ipType=None, dnsbl=None)
            self.assertEqual(result['purity'], 100-risk)
            self.assertEqual((result['bot_score'], result['ip_src'], result['ip_attr']), ('N/A', '未知', '未知'))
            self.assertNotIn('dnsbl', result['report'])
        self.assertEqual(self.parse(botRatio={'botPct': 0})['bot_score'], '0%')
        self.assertEqual(self.parse(ip='::1')['error_kind'], 'ipv6')
        self.assertTrue(self.parse(ip='invalid')['error'])
        response = Mock(status_code=200)
        response.json.side_effect = ValueError('HTML challenge')
        self.assertTrue(XBudingSource()._parse(response)['error'])
        for status in (403, 429, 503):
            result = XBudingSource()._parse(Mock(status_code=status))
            self.assertEqual(result['retryable'], status == 503)
