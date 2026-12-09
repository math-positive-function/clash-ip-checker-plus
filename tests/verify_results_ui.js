const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
class Stream { constructor(url){this.url=url;this.readyState=1;} close(){this.closed=true;this.readyState=2;} }
const context=vm.createContext({console,URL,EventSource:Stream,AbortController,setTimeout,clearTimeout});
vm.runInContext(fs.readFileSync(process.argv[2],'utf8'),context);
const make=()=>context.app();
const row=(id,risk,status='✅')=>({id,risk,ip:'203.0.113.1',source:'ippure',status,error:''});

async function main(){
    const a=make();
    assert.equal(a.config.concurrency,8);assert.equal(a.exportThreshold,20);
    assert.equal(a.lowRiskThreshold,35);
    a.nodes=[row(0,'0%'),row(1,'85%'),{...row(2,'20%'),error:'timeout'},row(3,'' ,'pending'),row(4,'','checking')];
    assert.equal(a.statistics.success,2);assert.equal(a.statistics.failed,1);
    assert.equal(a.statistics.pending,1);assert.equal(a.statistics.checking,1);
    assert.equal(a.statistics.successRate,'66.7%');
    assert.equal(a.statistics.lowRisk,1);
    a.resultFilter='lowRisk';assert.deepEqual(Array.from(a.filteredNodes,node=>node.id),[0]);
    assert.equal(a.getRiskClass('30%'),'risk-green');assert.equal(a.getRiskClass('30.9%'),'risk-yellow');
    assert.equal(a.getRiskClass('10%'),'risk-white');assert.equal(a.getRiskClass('10.1%'),'risk-green');
    for(const value of ['%','NaN','101%','-1%','0x10'])assert.equal(a.resultGroup(row(9,value)),'failed');
    assert.equal(a.resultGroup({...row(9,'1%'),ip:'999.1.1.1'}),'failed');
    a.resultFilter='success';assert.equal(a.filteredNodes.length,2);
    a.selectOnlyVisible();assert.deepEqual(Array.from(a.selected),[0,1]);
    a.resultFilter='failed';a.toggleAll({target:{checked:true}});
    assert.deepEqual(Array.from(a.selected),[0,1,2]);
    a.selectOnlyVisible();assert.deepEqual(Array.from(a.selected),[2]);
    a.nodes[2]=row(2,'82%');assert.equal(a.statistics.success,3);assert.equal(a.filteredNodes.length,0);

    a.yamlContent='keep-input';a.exportedYaml='old preview';a.exportFilename='old.yaml';a.exportUrl='/old';
    a.riskFilterMax=35;a.riskSort='desc';
    a.taskId='old';a.connectSSE();const old=a.eventSource;
    a.resetResults();assert(old.closed);assert.equal(a.nodes.length,0);assert.equal(a.selected.length,0);
    assert.equal(a.exportedYaml,'');assert.equal(a.exportFilename,'');assert.equal(a.exportUrl,'');
    assert.equal(a.yamlContent,'keep-input');assert.equal(a.progress,0);assert.equal(a.resultFilter,'all');
    assert.equal(a.riskFilterMax,'');assert.equal(a.riskSort,'original');
    a.taskId='new';a.nodes=[row(0,'','pending')];a.isRunning=true;a.connectSSE();const current=a.eventSource;
    const event=(task)=>({data:JSON.stringify({type:'progress',task_id:task,progress:1,node:row(0,'10%')})});
    old.onmessage(event('old'));assert.equal(a.nodes[0].status,'pending');
    current.onmessage(event('old'));assert.equal(a.nodes[0].status,'pending');
    current.onmessage(event('new'));assert.equal(a.statistics.success,1);
    assert(current.url.includes('task_id=new'));

    const b=make();let resolve;
    context.fetch=()=>new Promise(done=>resolve=done);
    const restore=b.restoreResults();b.resetResults();b.nodes=[{id:7,status:'pending'}];
    resolve({ok:true,json:async()=>({nodes:[row(99,'5%')],task_id:'old'})});
    await restore;assert.equal(b.nodes[0].id,7);

    const c=make();c.runtimeReady=true;c.yamlContent='input';c.nodes=[row(99,'5%')];c.exportedYaml='old preview';
    let calls=0;
    context.fetch=async(url)=>{
        calls++;
        if(url==='/api/validate')return {ok:true,json:async()=>({valid:true})};
        if(url==='/api/start'){
            assert.equal(c.nodes.length,0);assert.equal(c.exportedYaml,'');
            return {ok:true,json:async()=>({task_id:'fresh',total:1})};
        }
        return {ok:true,json:async()=>({task_id:'fresh',nodes:[row(0,'','pending')]})};
    };
    await c.startCheck();assert.equal(c.taskId,'fresh');assert.equal(c.nodes.length,1);
    assert.equal(c.statistics.pending,1);assert.equal(c.statistics.success,0);assert.equal(c.isStarting,false);
    const before=calls;await c.startCheck();assert.equal(calls,before);
    const blocked=make();blocked.runtimeReady=true;blocked.runtimeNeedsRestart=true;blocked.nodes=[row(99,'5%')];
    await blocked.startCheck();assert.equal(calls,before);assert.equal(blocked.nodes.length,1);assert(blocked.error.includes('重启'));
    const serial=make();serial.runtimeReady=true;serial.config.execution_mode='serial';serial.nodes=[row(99,'5%')];
    await serial.startCheck();assert.equal(calls,before);assert.equal(serial.nodes.length,1);assert(serial.error.includes('必须填写 Clash API 密钥'));
    c.runtimeInfo={revision:'20261205-results',request_timeout:20,node_timeout:50};
    assert(c.timeoutDescription.includes('20'));assert(c.timeoutDescription.includes('50'));
    const exported=make();exported.exportProfileName='我的订阅-已检测';
    exported.exportedYaml='fixture';exported.exportAppliedThreshold=20;
    assert.equal(exported.downloadFilename,'我的订阅-已检测.yaml');
    exported.exportKind='script';assert.equal(exported.downloadFilename,'我的订阅-已检测-离线扩展.js');
    context.window={location:{href:'http://127.0.0.1:38627/'}};
    exported.exportUrl='/api/export-file/clash_checked_12345678.yaml?name=old';exported.importToClash();
    const scheme=new URL(context.window.location.href),download=new URL(scheme.searchParams.get('url'));
    assert.equal(scheme.searchParams.get('name'),'我的订阅-已检测');
    assert.equal(download.searchParams.get('name'),'我的订阅-已检测');
    exported.exportProfileName='..\\CON.yaml';assert(!exported.downloadFilename.includes('\\'));

    const grouping=make();grouping.nodes=[row(0,'19.9%'),row(1,'20%'),row(2,'30%'),row(3,'','pending')];
    assert.equal(grouping.statistics.lowRisk,3);grouping.exportThreshold=10;assert.equal(grouping.statistics.lowRisk,3);
    const sorted=make();sorted.nodes=[row(8,'34.9%'),row(3,'34.9%'),row(2,'100%'),row(7,'0%'),row(9,'','pending'),row(1,'20%'),row(4,'35%'),{...row(6,'1%'),error:'failed'}];
    const originalOrder=Array.from(sorted.nodes,node=>node.id);
    assert.equal(sorted.statistics.lowRisk,4);
    sorted.resultFilter='lowRisk';assert.deepEqual(Array.from(sorted.filteredNodes,node=>node.id),[8,3,7,1]);
    sorted.resultFilter='all';sorted.riskSort='asc';
    assert.deepEqual(Array.from(sorted.filteredNodes,node=>node.id),[7,1,8,3,4,2,9,6]);
    sorted.riskSort='desc';assert.deepEqual(Array.from(sorted.filteredNodes,node=>node.id),[2,4,8,3,1,7,9,6]);
    assert.deepEqual(Array.from(sorted.nodes,node=>node.id),originalOrder);
    sorted.riskSort='original';assert.deepEqual(Array.from(sorted.filteredNodes,node=>node.id),originalOrder);
    sorted.riskFilterMax=35;assert.deepEqual(Array.from(sorted.filteredNodes,node=>node.id),[8,3,7,1]);
    sorted.riskFilterMax=20;assert.deepEqual(Array.from(sorted.filteredNodes,node=>node.id),[7]);
    sorted.selectOnlyVisible();assert.deepEqual(Array.from(sorted.selected),[7]);
    sorted.riskFilterMax=0;assert.equal(sorted.filteredNodes.length,0);
    sorted.riskFilterMax=101;assert.equal(sorted.riskFilterInvalid,true);assert.equal(sorted.filteredNodes.length,0);
    sorted.riskFilterMax='';assert.equal(sorted.riskFilterInvalid,false);assert.equal(sorted.filteredNodes.length,8);
    const generated=make();generated.runtimeReady=true;generated.selected=[0];generated.$refs={exportModal:{showModal(){}}};generated.$nextTick=()=>{};
    const requests=[];
    context.fetch=(url,options)=>new Promise(resolve=>requests.push({url,body:JSON.parse(options.body),resolve}));
    const oldExport=generated.exportYaml();assert.equal(generated.exportReady,false);
    generated.exportThreshold=30;const latestExport=generated.refreshExport();
    assert.equal(requests[0].body.risk_threshold,20);assert.equal(requests[1].body.risk_threshold,30);
    requests[1].resolve({ok:true,json:async()=>({yaml:'new 30',filename:'new.yaml',url:'/new.yaml'})});await latestExport;
    assert.equal(generated.exportReady,true);assert.equal(generated.exportAppliedThreshold,30);
    requests[0].resolve({ok:true,json:async()=>({yaml:'old 20',filename:'old.yaml',url:'/old.yaml'})});await oldExport;
    assert.equal(generated.exportedYaml,'new 30');assert.equal(generated.exportUrl,'/new.yaml');
    generated.exportThreshold=10;assert.equal(generated.exportReady,false);
    const previousHref=context.window.location.href;generated.importToClash();assert.equal(context.window.location.href,previousHref);
    generated.exportThreshold='';await generated.refreshExport();assert(generated.exportError.includes('阈值'));assert.equal(generated.exportReady,false);
    generated.exportThreshold=20;
    context.fetch=async()=>{throw Object.assign(new Error('aborted'),{name:'AbortError'});};
    await generated.refreshExport();assert.equal(generated.isExporting,false);assert(generated.exportError.includes('20 秒'));
    console.log('UI outcome groups, reset, late snapshot/SSE rejection, and new-run initialization passed.');
}
main().catch(error=>{console.error(error);process.exitCode=1;});
