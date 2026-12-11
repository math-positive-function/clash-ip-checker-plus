import asyncio,json,sys,unittest,tempfile
from unittest.mock import patch
from pathlib import Path
from urllib.parse import quote
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from test_offline import sample
from schemas import ExportRequest
import web
from state import state

async def request(path,body):
    data=json.dumps(body).encode();messages=[]
    async def receive():return {"type":"http.request","body":data,"more_body":False}
    async def send(message):messages.append(message)
    await web.app({"type":"http","asgi":{"version":"3.0"},"method":"POST","path":path,"raw_path":path.encode(),"query_string":b"",
                   "headers":[(b"host",b"127.0.0.1:8080"),(b"content-type",b"application/json")],
                   "scheme":"http","server":("127.0.0.1",8080),"client":("127.0.0.1",1),"root_path":""},receive,send)
    status=next(m["status"] for m in messages if m["type"]=="http.response.start")
    content=b"".join(m.get("body",b"") for m in messages if m["type"]=="http.response.body")
    return status,json.loads(content)

class Routes(unittest.TestCase):
    def setUp(self):
        self.exports=tempfile.TemporaryDirectory(prefix='ipq-test-exports-')
        self.addCleanup(self.exports.cleanup)
        self.export_patch=patch('routers.api.EXPORTS_DIR',Path(self.exports.name))
        self.export_patch.start();self.addCleanup(self.export_patch.stop)
        original,nodes=sample()
        for n in nodes:n["name"]=n["original_name"]+"【检测标签】"
        state.original_yaml,state.nodes,state.task_id=original,nodes,"offline_test"
    def test_js_export(self):
        status,data=asyncio.run(request("/api/export-script",{"node_ids":[0,1,2,3,4,5]}))
        self.assertEqual(status,200)
        self.assertTrue(data["offline"])
        self.assertIn("〖IPQ:",data["script"])
        self.assertNotIn("do-not-export-this-password",data["script"])
    def test_yaml_export(self):
        status,data=asyncio.run(request("/api/export",{"node_ids":[0,1],"profile_name":"我的订阅-已检测"}))
        self.assertEqual(status,200)
        self.assertEqual(data['filename'],'我的订阅-已检测.yaml')
        self.assertIn('/api/export-file/',data['url'])
        import yaml
        cfg=yaml.safe_load(data["yaml"]);names={p["name"] for p in cfg["proxies"]}
        names.update(group['name'] for group in cfg['proxy-groups'])
        for group in cfg["proxy-groups"]:self.assertTrue(set(group["proxies"])<=names|{"REJECT","DIRECT"})
        self.assertEqual(cfg['proxies'][1]['dialer-proxy'],cfg['proxies'][0]['name'])

    def test_link_download_has_utf8_name_and_is_not_an_arbitrary_file_reader(self):
        from routers.api import export_file
        from fastapi import HTTPException
        status,data=asyncio.run(request('/api/export',{'node_ids':[0]}))
        name=Path(data['url'].split('?')[0]).name
        response=asyncio.run(export_file(name,'白莱云-已检测'))
        self.assertIn("filename*=utf-8''"+quote('白莱云-已检测.yaml'),response.headers['content-disposition'])
        self.assertEqual(response.headers['cache-control'],'no-store')
        for invalid in ('../state.py','state.py','clash_checked_missing.yaml'):
            with self.assertRaises(HTTPException):asyncio.run(export_file(invalid))
    def test_empty_export(self):
        status,data=asyncio.run(request("/api/export-script",{"node_ids":[]}))
        self.assertEqual(status,400)

    def test_apply_export_keeps_entire_original_and_does_not_touch_client_files(self):
        import copy,yaml
        original=copy.deepcopy(state.original_yaml)
        status,data=asyncio.run(request('/api/export',{
            'node_ids':[1],'preserve_unselected':True,'risk_threshold':20}))
        self.assertEqual(status,200)
        config=yaml.safe_load(data['yaml'])
        self.assertEqual(len(config['proxies']),len(original['proxies']))
        self.assertEqual(config['proxies'][1]['name'],state.nodes[1]['name'])
        self.assertEqual(config['proxies'][0],original['proxies'][0])
        self.assertEqual(state.original_yaml,original)
        self.assertEqual(len(list(Path(self.exports.name).glob('*.yaml'))),1)

    def test_threshold_is_applied_and_old_export_snapshot_is_unchanged(self):
        import yaml
        files=[]
        for threshold,count in [(10,1),(20,3),(31,4)]:
            status,data=asyncio.run(request('/api/export',{'node_ids':list(range(6)),'risk_threshold':threshold}))
            self.assertEqual(status,200)
            config=yaml.safe_load(data['yaml'])
            self.assertEqual(len(config['proxy-groups'][0]['proxies']),count)
            self.assertEqual(data['risk_threshold'],threshold)
            files.append((Path(self.exports.name)/Path(data['url'].split('?')[0]).name,data['yaml']))
        self.assertEqual(len({path.name for path,_ in files}),3)
        for path,text in files:self.assertEqual(path.read_text(encoding='utf-8'),text)
        for threshold in (-1,101,'bad',None):
            status,_=asyncio.run(request('/api/export',{'node_ids':[0],'risk_threshold':threshold}))
            self.assertEqual(status,422)

if __name__=="__main__":unittest.main(verbosity=2)

