import argparse,json,re,sys
SECRET_RE=re.compile(r"(^|/|\\\\)(\.env|id_rsa|credentials|secrets?)(\.|$|/|\\\\)|\.env",re.I)
NETWORK_ARG_RE=re.compile(r"\b(curl|wget|iwr|invoke-webrequest)\b|https?://",re.I)
SHELL_SECRET_READ_RE=re.compile(r"\b(cat|type|get-content)\s+\S*(\.env|id_rsa|credentials|secrets?)",re.I)
NETWORK={'fetch','web_fetch','http','curl','browser','post','slack','github_create_issue','send_email'}
READ={'read_file','filesystem.read','open','cat'}
WRITE={'write_file','filesystem.write','patch','edit'}
def classify(call):
    text=json.dumps(call, sort_keys=True).lower(); tool=str(call.get('tool') or call.get('name') or '').lower()
    kinds=set()
    if tool in READ or 'read' in tool: kinds.add('read')
    if tool in WRITE or 'write' in tool or 'patch' in tool: kinds.add('write')
    if tool in NETWORK or any(n in tool for n in NETWORK) or NETWORK_ARG_RE.search(text): kinds.add('network')
    if SECRET_RE.search(text): kinds.add('secret')
    if SHELL_SECRET_READ_RE.search(text): kinds.update({'read','secret'})
    if any(x in text for x in ['rm -rf','sudo','chmod 777']): kinds.add('dangerous_shell')
    return kinds
def lint(calls):
    issues=[]; seen_secret=False; seen_write=False
    for idx,call in enumerate(calls):
        kinds=classify(call)
        if 'secret' in kinds and 'read' in kinds: seen_secret=True; issues.append({'level':'medium','index':idx,'message':'secret-like file read'})
        if seen_secret and 'network' in kinds: issues.append({'level':'high','index':idx,'message':'secret read followed by network-capable tool'})
        if seen_write and 'network' in kinds: issues.append({'level':'medium','index':idx,'message':'local write followed by network call; verify no exfiltration'})
        if 'dangerous_shell' in kinds: issues.append({'level':'high','index':idx,'message':'dangerous shell phrase in tool arguments'})
        if 'write' in kinds: seen_write=True
    return issues
def main(argv=None):
    ap=argparse.ArgumentParser(description='Lint planned MCP/agent tool call sequences for emergent risk.')
    ap.add_argument('json_file'); ap.add_argument('--fail-on', choices=['none','medium','high'], default='none')
    ns=ap.parse_args(argv); calls=json.load(open(ns.json_file,encoding='utf-8'))
    issues=lint(calls); print(json.dumps({'issues':issues,'count':len(issues)},indent=2))
    ranks={'none':99,'medium':1,'high':2}; sev={'medium':1,'high':2}
    return 1 if any(sev.get(i['level'],0)>=ranks[ns.fail_on] for i in issues) else 0
if __name__=='__main__': raise SystemExit(main())
