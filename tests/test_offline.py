import asyncio
import copy
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from core.offline_export import fingerprint, make_extension, bucket, score_of,checked_config,profile_name,GROUPS,result_name
from core.sources.ippure import IPPureSource

def sample():
    proxies=[{"name":"节点"+str(i),"type":"trojan","server":"node"+str(i)+".example.invalid","port":443,"password":"do-not-export-this-password","sni":"node.example.invalid","udp":True} for i in range(6)]
    proxies[1]["dialer-proxy"]=proxies[0]["name"]
    cfg={"proxies":proxies,"proxy-groups":[{"name":"主选择","type":"select","proxies":[p["name"] for p in proxies]}],
         "rules":["DOMAIN,example.org,节点0","IP-CIDR,1.1.1.0/24,节点1,no-resolve","MATCH,主选择"]}
    nodes=[]
    for i,score in enumerate([0,10,11,30,31,None]):
        nodes.append({"id":i,"original_name":proxies[i]["name"],"proxy_config":copy.deepcopy(proxies[i]),
                      "score":score,"risk":str(score)+"%" if score is not None else "❓",
                      "type":"住宅" if i==0 else "机房","native":"原生","ip":"203.0.113."+str(i+1),
                      "checked_at":"2026-12-05T18:00:00+08:00","source":"ippure","error":"timeout" if score is None else ""})
    return cfg,nodes

class Exports(unittest.TestCase):
    def test_apply_to_original_preserves_unselected_nodes_and_all_references(self):
        original,nodes=sample();snapshot=copy.deepcopy(original)
        nodes[1]['name']=nodes[1]['original_name']+'【标签】'
        # Its dialer is unchecked. Applying must keep that dependency and every
        # other original node instead of pruning the subscription to a selection.
        config=checked_config(original,[nodes[1]],preserve_unselected=True)
        self.assertEqual(len(config['proxies']),len(original['proxies']))
        self.assertEqual(config['proxies'][0],original['proxies'][0])
        self.assertEqual(config['proxies'][1]['name'],nodes[1]['name'])
        self.assertEqual(config['proxies'][1]['dialer-proxy'],original['proxies'][0]['name'])
        self.assertEqual(config['proxies'][2:],original['proxies'][2:])
        self.assertIn('IP-CIDR,1.1.1.0/24,'+nodes[1]['name']+',no-resolve',config['rules'])
        self.assertEqual(config['rules'][0],original['rules'][0])
        self.assertEqual(original,snapshot)

    def test_apply_preserves_skipped_nodes_and_never_reuses_unchecked_scores(self):
        original,nodes=sample()
        original['proxies'].append({'name':'剩余流量','type':'http','server':'notice.invalid','port':80})
        nodes[0]['name']=nodes[0]['original_name']+'【已检测】'
        config=checked_config(original,[nodes[0]],preserve_unselected=True)
        low,daily=config['proxy-groups'][:2]
        self.assertEqual(low['proxies'],[nodes[0]['name']])
        self.assertEqual(daily['proxies'],[p['name'] for p in original['proxies'][1:]])
        self.assertEqual(config['proxies'][-1],original['proxies'][-1])
        bad={**nodes[0],'original_name':'其他订阅节点'}
        with self.assertRaisesRegex(ValueError,'不匹配'):
            checked_config(original,[bad],preserve_unselected=True)

    def test_rule_entry_gets_risk_groups_even_when_global_is_first(self):
        original,nodes=sample()
        for node in nodes:node['name']=node['original_name']
        original['proxy-groups'][:0]=[
            {'name':'GLOBAL','type':'select','proxies':['主选择']},
            {'name':'其他选择','type':'select','proxies':['节点0']},
        ]
        for default_rule in ('MATCH,主选择','FINAL,主选择'):
            with self.subTest(default_rule=default_rule):
                original['rules'][-1]=default_rule
                result=checked_config(original,nodes,30)
                groups={group['name']:group['proxies'] for group in result['proxy-groups']}
                added=[group['name'] for group in result['proxy-groups'][:2]]
                self.assertEqual(groups['主选择'][-2:],added)
                self.assertEqual(groups['GLOBAL'][-2:],added)
                self.assertEqual(groups['其他选择'],['节点0'])
                self.assertEqual(groups['主选择'][0],'节点0')
                self.assertEqual(result['rules'],original['rules'])
                self.assertEqual(checked_config(result,nodes,30),result)

    def test_annotated_subscription_exports_without_copying_parser_buffers(self):
        from ruamel.yaml import YAML
        original,nodes=sample()
        for node in nodes:node['name']=node['original_name']
        parser=YAML()
        import io
        stream=io.StringIO();parser.dump(original,stream)
        annotated=parser.load('# Subscription header\n'+stream.getvalue())
        # Exercise the same CommentedMap/Seq input produced by the web parser.
        for node,proxy in zip(nodes,annotated['proxies']):node['proxy_config']=proxy
        result=checked_config(annotated,nodes)
        self.assertEqual(result['proxies'][0]['server'],original['proxies'][0]['server'])
        self.assertEqual(result['rules'][-1],original['rules'][-1])
        self.assertEqual(annotated['proxies'][0]['name'],original['proxies'][0]['name'])

    def test_yaml_has_two_threshold_groups_and_preserves_references(self):
        original,nodes=sample();snapshot=copy.deepcopy(original)
        for node in nodes:node['name']=node['original_name']+'【标签】'
        config=checked_config(original,nodes)
        low,daily=config['proxy-groups'][:2]
        self.assertEqual(low['type'],'select')
        self.assertNotIn('url',low)
        self.assertEqual(daily['type'],'url-test')
        self.assertEqual(daily['url'],'https://www.gstatic.com/generate_204')
        self.assertEqual(daily['interval'],300)
        groups={group['name']:group['proxies'] for group in config['proxy-groups']}
        self.assertEqual(groups[GROUPS[0][1]],[node['name'] for node in nodes[:3]])
        self.assertEqual(groups[GROUPS[1][1]],[nodes[3]['name'],nodes[4]['name'],nodes[5]['original_name']])
        self.assertEqual(len(groups),3)
        self.assertEqual(groups['主选择'][0],nodes[0]['name'])
        self.assertEqual(config['proxies'][1]['dialer-proxy'],nodes[0]['name'])
        self.assertIn('DOMAIN,example.org,'+nodes[0]['name'],config['rules'])
        self.assertIn('IP-CIDR,1.1.1.0/24,'+nodes[1]['name']+',no-resolve',config['rules'])
        self.assertEqual(original,snapshot)
        again=checked_config(config,nodes)
        self.assertEqual(len(again['proxy-groups']),len(config['proxy-groups']))
        self.assertEqual(again,config)

    def test_group_types_and_fallback_when_either_bucket_is_empty(self):
        original,nodes=sample()
        for score in (0,100):
            with self.subTest(score=score):
                for node in nodes:
                    node.update(score=score,error='',name=node['original_name'])
                low,daily=checked_config(original,nodes)['proxy-groups'][:2]
                self.assertEqual(low['type'],'select')
                self.assertEqual(daily['type'],'url-test')
                empty=daily if score==0 else low
                self.assertEqual(empty['proxies'],['REJECT'])

    def test_failed_and_missing_scores_keep_original_name_in_all_outputs(self):
        from core.parallel_batch import node_result
        for result in ({'error':'timeout','pure_score':'❓','full_string':'【❌ 未取得评分】'},
                       {'error':None,'pure_score':'❓','full_string':'【旧标签】'},
                       {'error':'TLS','score':0,'pure_score':'0%','full_string':'【旧标签】'}):
            self.assertEqual(result_name('原始节点',result),'原始节点')
            self.assertEqual(node_result(0,{'name':'原始节点'},result,'ippure')['name'],'原始节点')
        self.assertEqual(result_name('原始节点',{'pure_score':'10%','full_string':'【标签】'}),'原始节点【标签】')

    def test_export_missing_dialer_is_rejected_and_names_are_safe(self):
        original,nodes=sample()
        for node in nodes:node['name']=node['original_name']+'【标签】'
        with self.assertRaisesRegex(ValueError,'节点0'):checked_config(original,[nodes[1]])
        self.assertEqual(profile_name('我的订阅.yaml'),'我的订阅')
        self.assertEqual(profile_name('CON'),'配置-CON')
        self.assertNotIn('/',profile_name('../bad/name'))
        self.assertEqual(profile_name(' . '),'节点检测结果')

    def test_boundaries_and_missing(self):
        self.assertEqual([bucket({"score":s}) for s in [0,19.99,20,20.01,30,None,True,-1,101]],['clean','clean','daily','daily','daily','daily','daily','daily','daily'])
        self.assertEqual(bucket({"score":0,"error":"failed"}),'daily')
        self.assertEqual(bucket({'score':20},30),'clean')
        self.assertEqual(bucket({'score':30},30),'daily')

    def test_threshold_changes_merge_legacy_groups_without_stale_references(self):
        original,nodes=sample()
        for node in nodes:node['name']=node['original_name']+'【标签】'
        first=checked_config(original,nodes,30)
        old=first['proxy-groups'][0]['name']
        first['rules'].append('DOMAIN,legacy.example,'+old)
        first['proxy-groups'].append({'name':'❓ IP 风险 · 未检测/失败','type':'select','proxies':[nodes[5]['original_name']]})
        updated=checked_config(first,nodes,10)
        self.assertEqual(len(updated['proxy-groups']),3)
        low,daily=updated['proxy-groups'][:2]
        self.assertIn('<10%',low['name'])
        self.assertEqual(low['proxies'],[nodes[0]['name']])
        self.assertEqual(len(daily['proxies']),5)
        self.assertIn('DOMAIN,legacy.example,'+low['name'],updated['rules'])
        self.assertNotIn(old,{group['name'] for group in updated['proxy-groups']})


    def test_js_without_service_and_changed_nodes(self):
        original,nodes=sample()
        work=ROOT/"data"/"test-output";work.mkdir(parents=True,exist_ok=True)
        node_binary=shutil.which("node")
        if not node_binary:
            candidate=Path.home()/".cache/codex-runtimes/codex-primary-runtime/dependencies/node/bin/node.exe"
            node_binary=str(candidate) if candidate.exists() else None
        if not node_binary:self.skipTest("Node.js unavailable")
        fixture=copy.deepcopy(original)
        fixture["proxies"].append({"name":"新增节点","type":"ss","server":"new.example.invalid","port":443,"cipher":"aes-128-gcm","password":"new"})
        fixture["proxies"].append({**original["proxies"][0],"name":"原名但密码改变","password":"changed"})
        (work/"fixture.json").write_text(json.dumps(fixture,ensure_ascii=False),encoding="utf-8")
        runner=Path(__file__).with_name("verify_extension.js")
        for mode in ["groups","rename"]:
            for threshold in [10,20,30,31]:
                text=make_extension(nodes,mode,threshold)
                self.assertNotIn("do-not-export-this-password",text)
                self.assertNotIn("127.0.0.1",text)
                self.assertNotIn("fetch(",text)
                path=work/(mode+".js");path.write_text(text,encoding="utf-8")
                subprocess.run([node_binary,str(runner),str(path),str(work/"fixture.json"),mode,str(threshold)],check=True,capture_output=True,text=True)

    def test_api_unknown_fields(self):
        class Response:
            status_code=200
            payload={}
            def json(self):return self.payload
        class Session:
            def __init__(self,**kwargs):pass
            def __enter__(self):return self
            def __exit__(self,*args):pass
            def get(self,url):
                self_url=url
                assert self_url=="https://my.ippure.com/v1/info"
                return Response()
        with patch("core.sources.ippure.Session",Session):
            Response.payload={"ip":"203.0.113.10","fraudScore":0}
            result=IPPureSource()._parse(Response())
            self.assertEqual(result["pure_score"],"0%")
            self.assertEqual(result["ip_attr"],"未知")
            self.assertEqual(result["ip_src"],"未知")
            Response.payload={"ip":"203.0.113.10"}
            self.assertTrue(IPPureSource()._parse(Response())["error"])
            Response.payload={"ip":"203.0.113.10","fraudScore":False}
            self.assertTrue(IPPureSource()._parse(Response())["error"])


if __name__=="__main__":
    unittest.main(verbosity=2)

