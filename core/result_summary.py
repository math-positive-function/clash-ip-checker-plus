"""Detection outcomes are separate from IP risk categories."""
import ipaddress
from .offline_export import score_of

def measurement_policy(config):
    mode=config.get('execution_mode','parallel')
    fast=config.get('fast_mode',True)
    policy={'execution_mode':mode,'fast_mode':fast,
            'source':config.get('source','ippure') if fast else 'ippure',
            'fallback':config.get('fallback',True) if fast else False}
    if not fast:policy['headless']=config.get('headless',True)
    if fast and policy['source']=='scamalytics':policy['scamalytics_region']=config.get('scamalytics_region','eu')
    if mode=='serial':
        policy['clash_api_url']=config.get('clash_api_url','http://127.0.0.1:9097').rstrip('/')
        policy['selector_name']=config.get('selector_name','GLOBAL')
    return policy

def result_group(node):
    status=node.get('status')
    if status in ('pending','checking'):
        return status
    if node.get('error') or node.get('source') in ('failed','timeout') or str(status or '').startswith('❌'):
        return 'failed'
    try:
        ipaddress.ip_address(node.get('ip',''))
    except (TypeError,ValueError):
        return 'failed'
    return 'success' if score_of(node) is not None else 'failed'

def summarize(nodes):
    counts={'total':len(nodes),'success':0,'failed':0,'pending':0,'checking':0}
    for node in nodes:counts[result_group(node)]+=1
    counts['completed']=counts['success']+counts['failed']
    counts['success_rate']=round(counts['success']*100/counts['completed'],1) if counts['completed'] else None
    return counts
