const assert=require("node:assert/strict"),fs=require("node:fs"),vm=require("node:vm");
const [source,fixture,mode,thresholdText]=process.argv.slice(2);
const threshold=Number(thresholdText),scores=[0,10,11,30,31];
const input=JSON.parse(fs.readFileSync(fixture,"utf8"));
const context=vm.createContext({});
vm.runInContext("function main(c){c.existingCustomRule=true;return c;}\n"+fs.readFileSync(source,"utf8"),context,{timeout:2000});
const result=context.main(structuredClone(input),"测试订阅");
assert.equal(result.existingCustomRule,true);
assert.equal(result["proxy-groups"].length,3);
const low=result['proxy-groups'][0],daily=result['proxy-groups'][1];
assert.equal(low.type,'select');
assert.equal(low.url,undefined);
assert.equal(daily.type,'url-test');
assert.equal(daily.url,'https://www.gstatic.com/generate_204');
assert.equal(daily.interval,300);
assert(low.name.includes('<'+threshold+'%'));
assert.equal(low.proxies.length,scores.filter(score=>score<threshold).length);
assert.equal(daily.proxies.length,scores.filter(score=>score>=threshold).length+3);
for(const name of low.proxies)assert(!daily.proxies.includes(name));
assert(result["proxy-groups"][0].proxies.some(n=>n.includes("IPQ:0|")));
assert(result["proxy-groups"][0].proxies.some(n=>n.includes("|IPPure/IPv4|")));
assert(result["proxy-groups"][0].name.includes("IP 风险"));
for(const name of ['新增节点','原名但密码改变','节点5'])assert(daily.proxies.includes(name));
const names=new Set([...result.proxies.map(p=>p.name),...result["proxy-groups"].map(g=>g.name),"REJECT","DIRECT"]);
for(const g of result["proxy-groups"])for(const n of g.proxies||[])assert(names.has(n),"missing group reference "+n);
for(const p of result.proxies)if(p["dialer-proxy"])assert(names.has(p["dialer-proxy"]),"missing dependency");
for(const r of result.rules){const v=r.split(",");assert(names.has(v[v.length-(v.at(-1)==="no-resolve"?2:1)]));}
const again=context.main(structuredClone(result),"测试订阅");
assert.equal(again.proxies.length,result.proxies.length);
assert.equal(again["proxy-groups"].length,result["proxy-groups"].length);
for(const p of again.proxies)assert((p.name.match(/〖IPQ:/g)||[]).length<=1,"duplicate label");
if(mode==="groups")assert.equal(result.proxies[0].name,"节点0");
else assert(result.proxies[0].name.includes("IPQ:0"));
assert(result['proxy-groups'].at(-1).proxies[0].startsWith('节点0'));
// GLOBAL and unrelated selectors can precede the selector actually used by rules.
for (const defaultRule of ['MATCH,主选择','FINAL,主选择']) {
    const routed=structuredClone(input);
    routed['proxy-groups'].unshift(
        {name:'GLOBAL',type:'select',proxies:['主选择']},
        {name:'其他选择',type:'select',proxies:['节点0']}
    );
    routed.rules[routed.rules.length-1]=defaultRule;
    const connected=context.main(routed,'测试订阅');
    const riskGroups=connected['proxy-groups'].slice(0,2).map(g=>g.name);
    for(const name of ['GLOBAL','主选择']) {
        assert.equal(JSON.stringify(connected['proxy-groups'].find(g=>g.name===name).proxies.slice(-2)),JSON.stringify(riskGroups));
    }
    assert.equal(connected['proxy-groups'].find(g=>g.name==='其他选择').proxies.length,1);
    assert.equal(connected.rules.at(-1),defaultRule);
    const repeated=context.main(structuredClone(connected),'测试订阅');
    assert.equal(JSON.stringify(repeated['proxy-groups']),JSON.stringify(connected['proxy-groups']));
}
if(mode==="groups") {
    const legacy=structuredClone(input);
    legacy["proxy-groups"].unshift({name:"⭐ IPPure · 纯净候选",type:"select",proxies:["节点0"]});
    legacy["proxy-groups"][1].proxies.unshift("⭐ IPPure · 纯净候选");
    legacy.rules.push("DOMAIN,legacy.example,⭐ IPPure · 纯净候选");
    legacy.proxies.push({...legacy.proxies[0],name:"节点0 〖IPQ:0|住宅|原生|2026-12-05〗"});
    const migrated=context.main(legacy,"测试订阅");
    assert.equal(migrated["proxy-groups"].length,3);
    assert(!migrated["proxy-groups"].some(g=>g.name.includes("IPPure ·")));
    assert.equal(migrated.proxies.length,result.proxies.length);
    assert(migrated.rules.includes("DOMAIN,legacy.example,"+low.name));
}
console.log("Offline JS "+mode+" passed, without any running service.");

