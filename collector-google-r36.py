"""Exact R32-to-R36 canonical reader overlay; no database mutation."""
import hashlib
READER='/opt/genius-vpn-web-v14/history_r20.py'
OLD='28c8d1e3ffd6bef73278ada31aab0f420e90e8e21f276c0400c8f2861d37cd98'
NEW='c9a8ff845e04160ae19dbab71e6ef6dadb7509dfdcc5e88ca1b661e9cf514914'
BLOCK="# R36: Google-owned public prefixes, including Google Cloud customer ranges.\n# Never disclose endpoint IPs to a remote lookup, never alter history rows.\nimport bisect as _gbisect, ipaddress as _gip, threading as _gthread\nimport urllib.request as _gurl, ssl as _gssl\n_GOOGLE_SOURCE_URLS=('https://www.gstatic.com/ipranges/goog.json','https://www.gstatic.com/ipranges/cloud.json')\n_GOOGLE_TTL=300\n_GOOGLE_LOCK=_gthread.Lock()\n_GOOGLE_CACHE=None\n_GOOGLE_RETRY=0.0\nclass _GoogleNoRedirect(_gurl.HTTPRedirectHandler):\n    def redirect_request(self,*args,**kwargs):\n        raise ValueError('Google prefix redirect refused')\ndef _google_fetch(url):\n    opener=_gurl.build_opener(_gurl.ProxyHandler({}),_GoogleNoRedirect(),_gurl.HTTPSHandler(context=_gssl.create_default_context()))\n    with opener.open(_gurl.Request(url,headers={'Accept':'application/json'}),timeout=4) as response:\n        if response.status!=200 or response.geturl()!=url:raise ValueError('Google prefix source')\n        raw=response.read(2*1024*1024+1)\n    if len(raw)>2*1024*1024:raise ValueError('Google prefixes too large')\n    return json.loads(raw)\ndef _google_index(feeds):\n    nets={4:[],6:[]}\n    if len(feeds)!=2:raise ValueError('both Google lists required')\n    for feed in feeds:\n        if type(feed) is not dict or not isinstance(feed.get('prefixes'),list) or not 10<=len(feed['prefixes'])<=30000:\n            raise ValueError('Google prefix feed shape')\n        count4=0\n        for entry in feed['prefixes']:\n            if type(entry) is not dict:raise ValueError('Google prefix entry')\n            fields=[k for k in ('ipv4Prefix','ipv6Prefix') if k in entry]\n            if len(fields)!=1 or type(entry[fields[0]]) is not str:raise ValueError('Google prefix fields')\n            net=_gip.ip_network(entry[fields[0]],strict=True)\n            if (net.version==4)!=(fields[0]=='ipv4Prefix') or not net.network_address.is_global or not net.broadcast_address.is_global or net.prefixlen<(8 if net.version==4 else 16):\n                raise ValueError('Google prefix scope')\n            nets[net.version].append(net)\n            count4+=net.version==4\n        if count4<1:raise ValueError('empty Google IPv4 list')\n    result={}\n    for ver,values in nets.items():\n        intervals=[(int(n.network_address),int(n.broadcast_address)) for n in _gip.collapse_addresses(values)]\n        intervals.sort()\n        result[ver]=(tuple(a for a,b in intervals),tuple(b for a,b in intervals))\n    if not _google_contains(result,'8.8.8.8') or not _google_contains(result,'8.8.4.4'):\n        raise ValueError('Google DNS prefix integrity')\n    return result\ndef _google_contains(index,ip):\n    a=_gip.ip_address(ip)\n    starts,ends=index[a.version]\n    p=_gbisect.bisect_right(starts,int(a))-1\n    return p>=0 and int(a)<=ends[p]\ndef _google_ranges():\n    global _GOOGLE_CACHE,_GOOGLE_RETRY\n    with _GOOGLE_LOCK:\n        now=time.monotonic()\n        if _GOOGLE_CACHE is not None and now-_GOOGLE_CACHE[0]<_GOOGLE_TTL:\n            return _GOOGLE_CACHE[1]\n        if now<_GOOGLE_RETRY:raise ValueError('Google ranges temporarily unavailable')\n        try:\n            index=_google_index([_google_fetch(url) for url in _GOOGLE_SOURCE_URLS])\n        except Exception:\n            _GOOGLE_RETRY=time.monotonic()+30\n            raise ValueError('Google ranges unavailable; fail closed') from None\n        _GOOGLE_CACHE=(time.monotonic(),index)\n        _GOOGLE_RETRY=0.0\n        return index\ndef _google_allowed(index,ip):\n    try:return int(not _google_contains(index,ip))\n    except (ValueError,TypeError):return 0\n\n"
def digest(data):return hashlib.sha256(data).hexdigest()
def render(data,*,lab=False):
    h=digest(data)
    if h==NEW:return data
    if lab and data==b'# synthetic JSON reader':return data
    if h!=OLD:raise ValueError('unreviewed collector reader baseline')
    text=data.decode()
    a='from public_collector import safe_rows, APPS, esc\n'
    b='        visibility,visibility_args=where,list(args)'
    if text.count(a)!=1 or text.count(b)!=1:raise ValueError('Google filter anchor')
    new=text.replace(a,a+BLOCK).replace(b,"        # Apply Google exclusion after all Facebook/CDN exception branches.\n        index=_google_ranges()\n        c.create_function('r36_google_allowed',1,lambda ip:_google_allowed(index,ip),deterministic=True)\n        where='('+where+') AND r36_google_allowed(ip)=1'\n"+b).encode()
    if digest(new)!=NEW:raise ValueError('Google filter candidate digest')
    compile(new,READER,'exec')
    return new
def overlay(get,over,*,lab=False):
    import json,portable as p
    out=dict(over);original=get(READER)
    candidate=render(original,lab=lab)
    if candidate!=original:
        out[READER]=candidate
        stamp=json.loads(out.get(p.STAMP,get(p.STAMP)))
        if READER in stamp['source_hashes']:
            if stamp['source_hashes'][READER]!=digest(original):raise ValueError('collector stamp mismatch')
            stamp['source_hashes'][READER]=digest(candidate)
            out[p.STAMP]=p.jbytes(stamp)
    return out

# Live current-host update. Only the canonical web reader is changed.
import pathlib, sys, os, stat, tempfile, subprocess, fcntl, ssl, http.client, json, time, types
P=pathlib.Path
DOMAIN='cdn.geniusapps.store'
UNIT='genius-vpn-web-v14.service'
WEB=P(READER).parent
def need(ok,msg):
    if not ok:raise RuntimeError(msg)
def cmd(*argv):
    result=subprocess.run(argv,capture_output=True,text=True,timeout=90)
    need(result.returncode==0,'command failed: '+argv[0]+' '+argv[1])
    return result.stdout.strip()
def prop(unit,key):return cmd('systemctl','show',unit,'-p',key,'--value')
def trusted(p,directory=False):
    s=p.lstat()
    need((stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode)) and s.st_uid==0 and not s.st_mode&0o022,'unsafe path '+str(p))
    return s
def atom(p,data,s):
    fd,n=tempfile.mkstemp(prefix='.r36-',dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchown(f.fileno(),s.st_uid,s.st_gid);os.fchmod(f.fileno(),stat.S_IMODE(s.st_mode))
            f.write(data);f.flush();os.fsync(f.fileno())
        os.replace(n,p)
        d=os.open(p.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(d)
        finally:os.close(d)
    finally:
        if os.path.exists(n):os.unlink(n)
def request(path):
    # Local TLS using exact domain SNI, public trust chain and hostname checks.
    # Do not disable certificate validation or send private registry data.
    import socket
    ctx=ssl.create_default_context()
    with socket.create_connection(('127.0.0.1',443),timeout=15) as raw:
        with ctx.wrap_socket(raw,server_hostname=DOMAIN) as s:
            s.sendall(('GET '+path+' HTTP/1.1\r\nHost: '+DOMAIN+'\r\nConnection: close\r\nAccept: application/json\r\n\r\n').encode())
            r=http.client.HTTPResponse(s);r.begin();body=r.read(10*1024*1024+1)
            need(len(body)<=10*1024*1024,'response too large')
            return r.status,r.getheader('Content-Type',''),body
def validate_response(status,typ,body,allowed=None,paged=False):
    need(status==200 and 'application/json' in typ,'Collector JSON unavailable')
    d=json.loads(body)
    keys={'schema_version','unique_ips','retention_days','scope','ips'}
    if paged:keys|={'total_unique_ips','page','next_page'}
    need(set(d)==keys and d['schema_version']==1 and d['retention_days'] is None and d['unique_ips']==len(d['ips']),'JSON schema/count change')
    ips=set()
    for row in d['ips']:
        need(set(row)=={'ip','applications','first_seen_utc_day','last_seen_utc_day'} and row['ip'] not in ips,'invalid IP row')
        ips.add(row['ip'])
        if allowed is not None:need(allowed(row['ip'])==1,'Google IP present in published API')
        for app in row['applications']:
            need(set(app)=={'name','package','endpoints'},'application schema changed')
            for e in app['endpoints']:need(set(e)=={'protocol','port','domain','first_seen_utc_day','last_seen_utc_day'},'endpoint schema changed')
    return d
def check_api(allowed=None):
    result=request('/collector/history.json')
    if result[0]!=413:return validate_response(*result,allowed)['unique_ips']
    page=1;count=0;received=set()
    while page<=10000:
        d=validate_response(*request('/collector/history.json?page='+str(page)),allowed,paged=True)
        need(d['page']==page,'wrong page')
        new={r['ip'] for r in d['ips']}
        need(not received&new,'duplicate paged IP');received|=new;count+=len(new)
        if d['next_page'] is None:return count
        need(d['next_page']==page+1,'invalid next page');page+=1
    raise RuntimeError('too many catalog pages')
def main():
    need(os.geteuid()==0 and sys.argv[1:]==['--apply'],'root --apply required')
    os.umask(0o077)
    path=P(READER);trusted(WEB,True);s=trusted(path)
    pub=WEB/'public_collector.py';trusted(pub)
    need(digest(pub.read_bytes())=='5d1e7e8a22c52d6336a4613f6d19b692cb29a209e0f1a43b6f1b159f827f4da4','unreviewed live collector')
    need(prop(UNIT,'ActiveState')=='active' and str(WEB/'web.py') in prop(UNIT,'ExecStart'),'web runtime not active or entrypoint changed')
    for relation in ('RequiredBy','BoundBy','ConsistsOf','PropagatesStopTo'):
        for unit in prop(UNIT,relation).split():need(prop(unit,'ActiveState')!='active','web restart would affect '+unit)
    # This release targets the existing R32 reader, including its R2 TLS contract.
    # Fail safely if an unexpected source manifest starts binding the reader.
    stamp=P('/etc/genius-migration-domain-r2/installed.json');trusted(stamp)
    need(READER not in json.loads(stamp.read_bytes())['source_hashes'],'reader unexpectedly covered by live TLS stamp')
    with os.fdopen(os.open('/run/lock/genius-collector-google-r36.lock',os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR,0o600),'w') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        old=path.read_bytes();new=render(old)
        sys.path.insert(0,str(WEB))
        candidate=types.ModuleType('r36_candidate');exec(compile(new,READER,'exec'),candidate.__dict__)
        index=candidate._google_ranges()
        allowed=lambda ip:candidate._google_allowed(index,ip)
        n=check_api()
        print('GOOGLE_OFFICIAL_GOOG_AND_CLOUD_FEEDS_PASS',flush=True)
        print('BEFORE_VISIBLE_IPS='+str(n),flush=True)
        if old==new:
            print('VISIBLE_UNIQUE_IPS='+str(check_api(allowed)),flush=True)
            print('RESULT=R36_GOOGLE_API_EXCLUSION_ALREADY_INSTALLED',flush=True);return
        backup=P(tempfile.mkdtemp(prefix='GENIUS_R36_GOOGLE_BACKUP_',dir='/root'))
        (backup/'history_r20.py').write_bytes(old)
        print('BACKUP='+str(backup),flush=True)
        need(path.read_bytes()==old,'reader changed during preflight')
        changed=False
        try:
            atom(path,new,s);changed=True
            need(digest(path.read_bytes())==NEW,'candidate readback mismatch')
            cmd('systemctl','restart',UNIT)
            time.sleep(1)
            need(prop(UNIT,'ActiveState')=='active','web inactive')
            after=check_api(allowed)
            probe=validate_response(*request('/collector/history.json?q=8.8.8.8'),allowed)
            need(probe['unique_ips']==0,'Google query not excluded')
            print('VISIBLE_UNIQUE_IPS='+str(after),flush=True)
            print('R36_JSON_SCHEMA_AND_GOOGLE_FILTER_PASS',flush=True)
        except BaseException:
            if changed:
                atom(path,old,s)
                cmd('systemctl','restart',UNIT)
                print('RESULT=R36_ROLLBACK_OLD_READER_RESTORED',flush=True)
            raise
        print('RESULT=R36_GOOGLE_API_EXCLUSION_INSTALLED',flush=True)
        print('NO_DB_WRITE; NO_APK_BUILD; NO_WIREGUARD_RESTART; NO_PHONE_API_RESTART; R14_BACKUP_TIMER_UNCHANGED',flush=True)
if __name__=='__main__':main()
