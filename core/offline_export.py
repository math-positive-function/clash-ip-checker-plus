"""Offline label/group exports. No network is used by the generated JS."""
import copy
import datetime
import json
import math
import re
from pathlib import Path

DEFAULT_RISK_THRESHOLD = 20

def risk_threshold(value):
    if isinstance(value,bool) or not isinstance(value,(int,float)) or not math.isfinite(value) or not 0<=value<=100:
        raise ValueError('分组阈值必须是 0～100 之间的数字')
    return float(value)

def group_definitions(threshold=DEFAULT_RISK_THRESHOLD):
    threshold=risk_threshold(threshold)
    return [('clean',f'🟢 IP 风险 · 低风险（<{threshold:g}%）'),('daily','📦 IP 风险 · 日常使用')]

GROUPS = group_definitions()
SKIP = ["剩余", "重置", "到期", "有效期", "官网", "网址", "更新", "公告", "续费", "套餐"]
ROOT = Path(__file__).resolve().parents[1]


def _normal(value):
    if isinstance(value, dict):
        return {str(k): _normal(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_normal(v) for v in value]
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return value


def fingerprint(proxy):
    body = {k: v for k, v in proxy.items() if k != "name"}
    text = json.dumps(_normal(body), sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    data = text.encode("utf-16-le")
    a, b = 2166136261, 2246822507
    for i in range(0, len(data), 2):
        unit = data[i] | data[i + 1] << 8
        a = ((a ^ unit) * 16777619) & 0xFFFFFFFF
        b = ((b ^ unit) * 16777619) & 0xFFFFFFFF
    return f"{a:08x}{b:08x}"


def score_of(node):
    if node.get("error"):
        return None
    value = node.get("score")
    if value is None:
        raw = str(node.get("risk", "")).strip().rstrip("%")
        try:
            value = float(raw)
        except (TypeError, ValueError):
            return None
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not 0 <= value <= 100:
        return None
    return int(value) if float(value).is_integer() else value


def bucket(node,threshold=DEFAULT_RISK_THRESHOLD):
    score = score_of(node)
    return 'clean' if score is not None and score<risk_threshold(threshold) else 'daily'


def result_name(name,result):
    measured={**result,'risk':result.get('pure_score')}
    return name+(result.get('full_string') or '') if score_of(measured) is not None else name


def metadata(node):
    return {
        "score": score_of(node), "ip": node.get("ip"),
        "attribute": node.get("type") or "未知",
        "origin": node.get("native") or "未知",
        "source": node.get("source") or "ippure",
        "checked_at": node.get("checked_at") or "",
        "error": node.get("error") or "",
    }


def labels_for(nodes):
    return {fingerprint(n["proxy_config"]): metadata(n) for n in nodes}


def profile_name(value):
    name=re.sub(r'[\x00-\x1f<>:"/\\|?*]', '_',str(value or '')).strip(' .')[:80]
    name=re.sub(r'\.(?:ya?ml|js)$','',name,flags=re.I).strip(' .')
    if not name:return '节点检测结果'
    if re.fullmatch(r'CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9]',name,re.I):name='配置-'+name
    return name


def checked_config(document,nodes,threshold=DEFAULT_RISK_THRESHOLD,*,preserve_unselected=False):
    """Export labelled nodes and the same risk groups as the offline extension."""
    # ruamel's comment tokens retain parser buffers. Deepcopying a large annotated
    # subscription can take minutes; generated exports only need configuration data.
    config=json.loads(json.dumps(document,ensure_ascii=False))
    if preserve_unselected:
        selected={node['original_name']:node for node in nodes}
        originals={proxy['name'] for proxy in config.get('proxies',[])}
        if set(selected)-originals:
            raise ValueError('检测结果与原订阅不匹配，请重新导入原订阅并检测')
        # Applying to an existing subscription must keep every original node,
        # including skipped and unchecked ones, plus their routing dependencies.
        nodes=[selected.get(proxy['name'],{
            'original_name':proxy['name'],'name':proxy['name'],
            'proxy_config':proxy,'score':None,'risk':'','error':'',
        }) for proxy in config.get('proxies',[])]
    definitions=group_definitions(threshold)
    nodes=[{**node,'name':node['name'] if score_of(node) is not None else node['original_name']} for node in nodes]
    names={node['original_name']:node['name'] for node in nodes}
    names.update({node['name']:node['name'] for node in nodes})
    deleted={p['name'] for p in document.get('proxies',[]) if p['name'] not in names}
    aliases={name:definitions[0][1] for name in ['⭐ IPPure · 纯净候选','🟢 IPPure · 备用','⭐ IP 风险 · 纯净候选','🟢 IP 风险 · 备用']}
    aliases.update({name:definitions[1][1] for name in ['📦 IPPure · 日常使用','❓ IPPure · 未检测/失败','📦 IP 风险 · 日常使用','❓ IP 风险 · 未检测/失败']})
    for group in config.get('proxy-groups',[]):
        if re.fullmatch(r'🟢 IP 风险 · 低风险（[<≤][0-9.]+(?:%|分)）',group['name']):aliases[group['name']]=definitions[0][1]
    group_names=[name for _,name in definitions]
    removed=set(group_names)|set(aliases)
    def reference(name):
        if name in deleted:raise ValueError(f'配置引用了未勾选的节点“{name}”，请一并勾选后导出')
        return names.get(name,aliases.get(name,name))
    config['proxies']=[]
    for node in nodes:
        proxy=json.loads(json.dumps(node['proxy_config'],ensure_ascii=False));proxy['name']=node['name']
        if proxy.get('dialer-proxy'):proxy['dialer-proxy']=reference(proxy['dialer-proxy'])
        config['proxies'].append(proxy)
    groups=[group for group in config.get('proxy-groups',[]) if group['name'] not in removed]
    for group in groups:
        if isinstance(group.get('proxies'),list):
            group['proxies']=[reference(name) for name in group['proxies'] if name not in deleted and name not in removed]
            if not group['proxies'] and not group.get('use') and not group.get('include-all'):
                group['proxies']=['REJECT']
    for key in ('listeners','tunnels'):
        for item in config.get(key,[]):
            if item.get('proxy'):item['proxy']=reference(item['proxy'])
    for key in ('proxy-providers','rule-providers'):
        for item in config.get(key,{}).values():
            if item.get('proxy'):item['proxy']=reference(item['proxy'])
    def remap_rules(rules):
        result=[]
        for rule in rules:
            if not isinstance(rule,str):result.append(rule);continue
            parts=rule.split(',')
            if len(parts)>1:
                index=-2 if parts[-1].strip()=='no-resolve' else -1
                target=parts[index].strip()
                if target in deleted:continue
                parts[index]=reference(target)
            result.append(','.join(parts))
        return result
    if 'rules' in config:config['rules']=remap_rules(config['rules'])
    for name,rules in config.get('sub-rules',{}).items():config['sub-rules'][name]=remap_rules(rules)
    buckets={key:[] for key,_ in definitions}
    for node in nodes:
        buckets[bucket(node,threshold)].append(node['name'])
    selectors=[group for group in groups if group.get('type')=='select' and isinstance(group.get('proxies'),list) and group['name']!='GLOBAL']
    # GLOBAL may appear first in exported Clash configs, but rule mode bypasses it.
    defaults=[parts[1].strip() for rule in config.get('rules',[]) if isinstance(rule,str)
              for parts in [rule.split(',')] if len(parts)>1 and parts[0].strip().upper() in ('MATCH','FINAL')]
    primary=next((group for target in defaults for group in selectors if group['name']==target),next(iter(selectors),None))
    for group in groups:
        if group is primary or (group['name']=='GLOBAL' and group.get('type')=='select' and isinstance(group.get('proxies'),list)):
            group['proxies'].extend(group_names)
    generated_groups=[]
    for key,name in definitions:
        group={'name':name,'type':'select','proxies':buckets[key] or ['REJECT']}
        if key=='daily':
            group.update({'type':'url-test','url':'https://www.gstatic.com/generate_204','interval':300})
        generated_groups.append(group)
    config['proxy-groups']=generated_groups+groups
    return config


def make_extension(nodes, mode="groups",threshold=DEFAULT_RISK_THRESHOLD):
    if mode not in ("groups", "rename"):
        raise ValueError("mode must be groups or rename")
    template = (ROOT / "core/offline_extension.js").read_text(encoding="utf-8")
    return (template.replace("__IPQ_RECORDS__",json.dumps(labels_for(nodes),ensure_ascii=False,separators=(",", ":")))
            .replace("__IPQ_MODE__",json.dumps(mode)).replace('__IPQ_THRESHOLD__',json.dumps(risk_threshold(threshold)))
            .replace('__IPQ_GROUPS__',json.dumps(group_definitions(threshold),ensure_ascii=False)))

