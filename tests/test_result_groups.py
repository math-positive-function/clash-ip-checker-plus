import asyncio
import json
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
from unittest.mock import patch,AsyncMock

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from core.result_summary import result_group,summarize,measurement_policy
from core.clash_api import DNS_TIMEOUT
from core.sources.base import (REQUEST_TIMEOUT,NODE_TIMEOUT,REQUEST_ATTEMPTS,RETRY_DELAY,
                               BROWSER_ATTEMPT_TIMEOUT,BROWSER_NODE_TIMEOUT)
from schemas import StartRequest,RecheckRequest
from state import state
from routers import api

def success(score=85):
    return {'id':0,'status':'✅','risk':f'{score}%','ip':'203.0.113.1','source':'ippure','error':''}

class OutcomeTests(unittest.TestCase):
    def test_policy_ignores_scheduler_but_keeps_measurement_rules(self):
        first={'execution_mode':'parallel','fast_mode':True,'source':'ippure','concurrency':1}
        self.assertEqual(measurement_policy(first),measurement_policy({**first,'concurrency':8}))
        self.assertNotEqual(measurement_policy(first),measurement_policy({**first,'source':'xbuding'}))
        self.assertNotEqual(measurement_policy(first),measurement_policy({**first,'execution_mode':'serial'}))
    def test_counts_separate_outcome_from_risk_and_unfinished_nodes(self):
        rows=[success(0),success(85),{**success(25),'ip':'2001:db8::1','source':'xbuding'},
              {**success(),'error':'timeout'},{**success(),'risk':'❓'},
              {'status':'pending'},{'status':'checking'}]
        self.assertEqual([result_group(n) for n in rows],['success','success','success','failed','failed','pending','checking'])
        self.assertEqual(summarize(rows),{'total':7,'success':3,'failed':2,'pending':1,'checking':1,'completed':5,'success_rate':60.0})
        self.assertIsNone(summarize([])['success_rate'])

    def test_missing_invalid_score_and_ip_are_failures(self):
        for changed in ({'risk':'%'},{'risk':'NaN'},{'risk':'101%'},{'risk':'-1%'},{'score':True},{'ip':'999.1.1.1'},{'source':'failed'}):
            self.assertEqual(result_group({**success(),**changed}),'failed')

    def test_uniform_timeout_budget(self):
        self.assertEqual(REQUEST_TIMEOUT,20)
        self.assertEqual(NODE_TIMEOUT,60)
        self.assertEqual((REQUEST_ATTEMPTS,RETRY_DELAY),(2,2))
        self.assertGreater(NODE_TIMEOUT,REQUEST_ATTEMPTS*(REQUEST_TIMEOUT+DNS_TIMEOUT)+RETRY_DELAY)
        self.assertGreater(BROWSER_NODE_TIMEOUT,REQUEST_ATTEMPTS*BROWSER_ATTEMPT_TIMEOUT+RETRY_DELAY)

    def test_ui_outcomes_reset_and_event_isolation(self):
        binary=shutil.which('node')
        if not binary:
            candidate=Path.home()/'.cache/codex-runtimes/codex-primary-runtime/dependencies/node/bin/node.exe'
            binary=str(candidate) if candidate.exists() else None
        if not binary:self.skipTest('Node unavailable')
        subprocess.run([binary,str(Path(__file__).with_name('verify_results_ui.js')),str(ROOT/'static/js/app.js')],check=True,capture_output=True,text=True)

class RunIsolationTests(unittest.IsolatedAsyncioTestCase):
    async def test_recheck_cannot_change_batch_source_or_mode(self):
        from fastapi import HTTPException
        state.nodes=[{'id':0,'original_name':'node','name':'node'}]
        state.run_config={'execution_mode':'parallel','source':'ippure','fast_mode':True}
        with patch('routers.api.recheck_parallel',new=AsyncMock()) as check:
            for config in ({**state.run_config,'source':'xbuding'},{**state.run_config,'execution_mode':'serial'}):
                with self.assertRaises(HTTPException) as error:await api.recheck_node(0,RecheckRequest(config=config))
                self.assertEqual(error.exception.status_code,400)
            check.assert_not_awaited()
    async def asyncSetUp(self):
        self.original=state.__dict__.copy()
        state.is_running=False;state.task=None

    async def asyncTearDown(self):
        if state.task and not state.task.done():
            state.task.cancel();await asyncio.gather(state.task,return_exceptions=True)
        state.__dict__.clear();state.__dict__.update(self.original)

    async def test_start_discards_old_rows_events_cache_and_progress(self):
        from core.ip_checker import IPChecker
        state.checker=IPChecker();state.checker.cache['old']=success()
        state.task_id='old-run';state.nodes=[{**success(),'name':'old-label'}]
        state.events=[{'type':'progress','node':state.nodes[0]}]
        state.progress=99;state.current_node='old-node'
        stream=await api.progress_stream('old-run')
        first=await anext(stream.body_iterator)
        self.assertIn('old-run',first)
        hold=asyncio.Event()
        async def fake_run(*args):await hold.wait()
        payload=StartRequest(yaml_content='proxies:\n- name: new-node\n  type: http\n  server: 127.0.0.1\n  port: 9999\n',config={'execution_mode':'parallel'})
        with patch('routers.api.ParallelRuntime'),patch('routers.api._run_check',fake_run):
            result=await api.start_check(payload)
        self.assertNotEqual(result['task_id'],'old-run')
        self.assertEqual(state.current_node,'')
        self.assertEqual(state.progress,0)
        self.assertEqual(state.events,[])
        self.assertEqual(state.checker.cache,{})
        self.assertEqual(len(state.nodes),1)
        self.assertEqual(state.nodes[0]['name'],'new-node')
        self.assertEqual(state.nodes[0]['risk'],'')
        self.assertEqual(state.nodes[0]['status'],'pending')
        response=await api.get_nodes()
        self.assertEqual(response['statistics']['pending'],1)
        with self.assertRaises(StopAsyncIteration):await anext(stream.body_iterator)

    async def test_stream_rejects_other_run_and_tags_current_events(self):
        from fastapi import HTTPException
        state.task_id='current';state.events=[{'type':'complete'}]
        with self.assertRaises(HTTPException) as error:await api.progress_stream('old')
        self.assertEqual(error.exception.status_code,409)
        stream=await api.progress_stream('current')
        event=await anext(stream.body_iterator)
        data=json.loads(event.removeprefix('data: ').strip())
        self.assertEqual(data['task_id'],'current')
        await stream.body_iterator.aclose()
