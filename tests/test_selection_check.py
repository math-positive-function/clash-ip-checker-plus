import asyncio,json,sys,unittest
from pathlib import Path
from unittest.mock import AsyncMock,patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from core.selection_check import filter_nodes,validate_selection
from test_routes import request
from state import state

class SelectionValidation(unittest.TestCase):
    def test_other_subscription(self):
        with self.assertRaisesRegex(ValueError,"配置不匹配"):
            validate_selection([{"name":"白菜云日本"}],{"飞鸟云日本":{},"GLOBAL":{"type":"Selector","all":["飞鸟云日本"]}},"GLOBAL")

    def test_non_manual_group(self):
        with self.assertRaisesRegex(ValueError,"不是手动选择"):
            validate_selection([{"name":"A"}],{"A":{},"Auto":{"type":"URLTest","all":["A"]}},"Auto")

    def test_group_membership(self):
        with self.assertRaisesRegex(ValueError,"不包含"):
            validate_selection([{"name":"A"}],{"A":{},"GLOBAL":{"type":"Selector","all":["B"]}},"GLOBAL")

    def test_correct_subscription(self):
        validate_selection([{"name":"A"}],{"A":{},"GLOBAL":{"type":"Selector","all":["A"]}},"GLOBAL")

    def test_renewal_is_not_a_node(self):
        self.assertEqual(filter_nodes([{"name":"续费: site"},{"name":"A"}],{"skip_keywords_str":""}),[{"name":"A"}])

    def test_request_rejected_before_mode_change(self):
        state.is_running=False
        payload={"yaml_content":"proxies:\n- name: 白菜云日本\n  type: ss\n  server: example.invalid\n  port: 443\n  cipher: aes-128-gcm\n  password: example\n","config":{"execution_mode":"serial","clash_api_secret":"test-secret"}}
        live={"飞鸟云日本":{},"GLOBAL":{"type":"Selector","all":["飞鸟云日本"]}}
        with patch("routers.api.ClashController.get_proxies",new=AsyncMock(return_value=live)),patch("routers.api.ClashController.set_mode",new=AsyncMock()) as change_mode:
            status,data=asyncio.run(request("/api/start",payload))
            self.assertEqual(status,400)
            self.assertIn("配置不匹配",data["detail"])
            self.assertFalse(state.is_running)
            change_mode.assert_not_awaited()

    def test_serial_empty_secret_is_rejected_before_any_controller_request(self):
        state.is_running=False
        payload={'yaml_content':'proxies:\n- name: A\n  type: http\n  server: 127.0.0.1\n  port: 9999\n',
                 'config':{'execution_mode':'serial','clash_api_secret':'  '}}
        with patch('routers.api.ClashController.get_proxies',new=AsyncMock()) as lookup:
            status,data=asyncio.run(request('/api/start',payload))
        self.assertEqual(status,400)
        self.assertIn('必须填写 Clash API 密钥',data['detail'])
        lookup.assert_not_awaited()

if __name__=="__main__":unittest.main(verbosity=2)

