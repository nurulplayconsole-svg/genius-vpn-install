#!/usr/bin/env bash
# R34 shared-host guard, preserving the owner-supplied fine-grained PAT.
# Code only. No browser OAuth on the target.
set +x
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $EUID -eq 0 ]] || { echo 'Root shell required.' >&2; exit 1; }
mode=${1:-install}
[[ $# -le 1 && ( $mode == install || $mode == --verify-credential ) ]] || { echo 'Unknown mode.' >&2; exit 1; }
if [[ $mode == install ]]; then
  [[ $(cat /proc/1/comm) == systemd ]] || { echo 'Real Ubuntu systemd VPS required.' >&2; exit 1; }
  grep -Eq '^ID="?ubuntu"?$' /etc/os-release
  grep -Eq '^VERSION_ID="?24\.04"?$' /etc/os-release
  # Guard before packages, prompts, and network calls.
  if [[ ! -d /root/.genius-r21-handoff ]]; then
    for p in /opt/genius-phone-enrollment /etc/genius-phone-boot-r1 /var/lib/genius-phone-enrollment /opt/genius-vpn-web-v14; do
      [[ ! -e "$p" && ! -L "$p" ]] || { echo 'Existing deployment: stopped without changes.' >&2; exit 1; }
    done
  fi
  # Stop before dependencies or owner authentication if any required port is
  # already occupied. Resume uses the verified journal and own runtime.
  if [[ ! -d /root/.genius-r21-handoff ]]; then
    command -v ss >/dev/null || { echo 'iproute2 required to detect port conflicts.' >&2; exit 1; }
    for spec in '-ltn 80' '-ltn 443' '-ltn 8443' '-ltn 18443' '-lun 51824' '-lun 51825'; do
      read -r proto port <<< "$spec"
      listening=$(ss -H "$proto" "sport = :$port")
      [[ -z "$listening" ]] || { echo "RESULT=R34_PORT_CONFLICT port=$port; NO_INSTALL_OR_HANDOFF" >&2; exit 1; }
    done
  fi
  missing=()
  for pkg in gh curl ca-certificates python3; do
    status=$(dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null || true)
    [[ "$status" == 'install ok installed' ]] || missing+=("$pkg")
  done
  if (( ${#missing[@]} )); then
    export LC_ALL=C DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
    apt-get update
    plan=$(apt-get -s install --no-install-recommends --no-remove --no-upgrade "${missing[@]}")
    if grep -Eq '^(Remv |Purg |Inst [^ ]+ \[)' <<< "$plan"; then
      echo 'RESULT=R34_DEPENDENCY_CONFLICT; EXISTING_PACKAGES_NOT_UPGRADED_OR_REMOVED' >&2; exit 1
    fi
    apt-get install -y --no-install-recommends --no-remove --no-upgrade "${missing[@]}"
  fi
else
  # Safe on the existing owner server; no apt or service changes.
  [[ -x /usr/bin/gh && -x /usr/bin/python3 ]] || { echo 'gh and python3 required for read-only check.' >&2; exit 1; }
fi
# Recovery credential is entered only via the controlling terminal, never
# embedded in a command line, public code, GitHub verifier, or shell history.
[[ -r /dev/tty && -w /dev/tty ]] || { echo 'Interactive private terminal required.' >&2; exit 1; }
a=$(mktemp -d /run/genius-r23-auth-XXXXXXXX)
trap 'rm -rf -- "$a"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
unset GH_TOKEN GITHUB_TOKEN GH_ENTERPRISE_TOKEN GITHUB_ENTERPRISE_TOKEN GH_DEBUG GITHUB_DEBUG GH_HOST GH_PROMPT_DISABLED GH_CONFIG_DIR GENIUS_R33_TOKEN
export GENIUS_R23_AUTH_ROOT="$a" GH_CONFIG_DIR="$a/gh" GIT_CONFIG_GLOBAL="$a/gitconfig" GIT_CONFIG_NOSYSTEM=1
mkdir -m700 "$GH_CONFIG_DIR" "$a/bin"
: > "$GIT_CONFIG_GLOBAL"
IFS= read -r -s -p 'Private Recovery Token (hidden): ' GENIUS_R33_TOKEN </dev/tty
printf '\n' >/dev/tty
[[ $GENIUS_R33_TOKEN =~ ^github_pat_[A-Za-z0-9_]{40,250}$ ]] || { unset GENIUS_R33_TOKEN; echo 'Fine-grained GitHub token required.' >&2; exit 1; }
printf '%s' "$GENIUS_R33_TOKEN" > "$a/token"
unset GENIUS_R33_TOKEN
# R23 strips GH_* variables when isolating auth. This root-private temporary
# shim uses the documented GH_TOKEN mechanism only for the pinned R23 API
# commands, keeping the token out of the main process environment and units.
cat > "$a/bin/gh" <<'PY'
#!/usr/bin/python3
import os, pathlib, re, stat, sys
OWNER='nurulplayconsole-svg'
REPOS={OWNER+'/'+x for x in ('genius-vpn-android','genius-vpn-dr-identity','genius-vpn-dr-data','genius-vpn-dr-escrow')}
ESCROW=OWNER+'/genius-vpn-dr-escrow'
def need(ok):
    if not ok:raise ValueError('R33 credential invocation refused')
def valid_args(args):
    # Exact API flag patterns needed by the immutable launchers and R23.
    if args[:3]==['api','--hostname','github.com']:
        rest=args[3:]; method='GET'
        if rest[:1]==['--method']:
            need(len(rest)>=3 and rest[1] in ('GET','POST','PATCH','DELETE','PUT'))
            method=rest[1];rest=rest[2:]
        need(bool(rest));endpoint=rest[0];suffix=rest[1:]
        need(suffix in ([],['--input','-'],['--jq','.login'],['--jq','.content']))
        if endpoint=='user':need(method=='GET' and suffix in ([],['--jq','.login']))
        else:
            need(re.fullmatch(r'repos/[A-Za-z0-9_.?&=/+\-]+',endpoint) is not None)
            parts=endpoint.split('?',1)[0].split('/')
            need(all(p not in ('','.','..') for p in parts) and len(parts)>=3 and '/'.join(parts[1:3]) in REPOS)
            if method!='GET':
                repo='/'.join(parts[1:3]); resource='/'.join(parts[3:])
                # Never allow deleting a repository or writing to Android/identity.
                # Only the exact handoff resources in the two recovery repos.
                need('?' not in endpoint and ((repo==OWNER+'/genius-vpn-dr-data' and ((method=='POST' and resource=='keys' and suffix==['--input','-']) or (method=='DELETE' and re.fullmatch('keys/[0-9]+',resource) and not suffix))) or (repo==ESCROW and ((method=='POST' and resource in ('git/blobs','git/trees','git/commits','git/refs') and suffix==['--input','-']) or (method=='PATCH' and resource=='git/refs/heads/main' and suffix==['--input','-']) or (method=='POST' and re.fullmatch(r'actions/workflows/(rolling-recover|epoch-recover-r21|recover)\.yml/dispatches',resource) and suffix==['--input','-'])))))
        return
    if args[:2]==['run','download']:
        need(len(args)==9 and re.fullmatch('[0-9]+',args[2]) is not None and args[3:5]==['--repo',ESCROW] and args[5]=='--name' and bool(re.fullmatch('[A-Za-z0-9_-]{1,150}',args[6])) and args[7]=='--dir' and pathlib.Path(args[8]).is_absolute())
        return
    need(False)
def main():
    valid_args(sys.argv[1:]);a=pathlib.Path(__file__).absolute().parent.parent
    need(os.geteuid()==0 and a.parent==pathlib.Path('/run') and a.name.startswith('genius-r23-auth-') and os.environ.get('GH_CONFIG_DIR')==str(a/'gh'))
    for d in (a,a/'gh',a/'bin'):
        st=d.lstat();need(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o700)
    fd=os.open(a/'token',os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        st=os.fstat(fd);need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1 and 0<st.st_size<=300)
        raw=os.read(fd,301);need(len(raw)==st.st_size)
    finally:os.close(fd)
    token=raw.decode('ascii');need(re.fullmatch(r'github_pat_[A-Za-z0-9_]{40,250}',token) is not None)
    env={k:v for k,v in os.environ.items() if not k.startswith(('GH_','GITHUB_','GIT_TRACE','GIT_CURL_VERBOSE'))}
    env.update(GH_TOKEN=token,GH_HOST='github.com',GH_CONFIG_DIR=str(a/'gh'),GH_PROMPT_DISABLED='1',GH_NO_UPDATE_NOTIFIER='1',GH_NO_EXTENSION_UPDATE_NOTIFIER='1')
    os.execve('/usr/bin/gh',['gh',*sys.argv[1:]],env)
if __name__=='__main__':
    try:main()
    except Exception:
        print('RESULT=R33_AUTH_COMMAND_BLOCKED',file=sys.stderr);sys.exit(1)
PY
chmod 700 "$a/bin/gh"
export PATH="$a/bin:/usr/sbin:/usr/bin:/sbin:/bin"
# Read-only check of exact owner and scoped private repos before any handoff.
python3 -B - <<'PY'
import json, subprocess, sys
OWNER='nurulplayconsole-svg'; UID=356600736

def get(path):
    p=subprocess.run(['gh','api','--hostname','github.com','--method','GET',path],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=45)
    if p.returncode:raise ValueError('API access refused')
    return json.loads(p.stdout)
def need(ok):
    if not ok:raise ValueError('owner/repository scope mismatch')
try:
    u=get('user');need(u.get('login')==OWNER and u.get('id')==UID)
    for name in ('genius-vpn-android','genius-vpn-dr-identity','genius-vpn-dr-data','genius-vpn-dr-escrow'):
        full=OWNER+'/'+name;prefix='repos/'+full
        q=get(prefix);need(q.get('full_name')==full and q.get('private') is True and q.get('visibility')=='private' and q.get('archived') is False and q.get('owner',{}).get('id')==UID)
        # Prove private contents and owner audit read permissions, not write.
        head=get(prefix+'/git/ref/heads/main');need(head.get('object',{}).get('type')=='commit')
        users=get(prefix+'/collaborators?affiliation=all&per_page=100');need(type(users) is list and len(users)<100 and all(x.get('login')==OWNER for x in users))
        need(get(prefix+'/invitations?per_page=100')==[])
    for name,expected in (('genius-vpn-dr-data',False),('genius-vpn-dr-escrow',True)):
        prefix='repos/'+OWNER+'/'+name
        need(get(prefix+'/actions/permissions').get('enabled') is expected)
        need(type(get(prefix+'/keys?per_page=100')) is list)
    print('RESULT=R34_OWNER_TOKEN_READONLY_PRECHECK_PASS')
except Exception:
    print('RESULT=R33_TOKEN_PRECHECK_BLOCKED; NO_RECOVERY_OR_HANDOFF',file=sys.stderr);sys.exit(1)
PY
readonly REPO=nurulplayconsole-svg/genius-vpn-android
gh api --hostname github.com "repos/$REPO/contents/migration/r25/identity_confirmation.py?ref=7ba5f3b341bc7318ab76571f47209f8f1547545e" --jq .content | base64 -d > "$a/identity.py"
printf '%s  %s\n' 6cb0b8d6ac2bda757e5b19ba037e7e7b6f1be256d673ca313be504176bc657ef "$a/identity.py" | sha256sum -c -
python3 -B "$a/identity.py" confirm
gh api --hostname github.com "repos/$REPO/contents/migration/install-r34.sh?ref=b563ad6dd383fb14953f7b2007782044af2175c2" --jq .content | base64 -d > "$a/r34.sh"
printf '%s  %s\n' e3e6dbd1cf2fc7c98e3eab52bdf01d564759f00149cde4d8efe57cbb66f19037 "$a/r34.sh" | sha256sum -c -
if [[ $mode == --verify-credential ]]; then
  echo 'RESULT=R34_OWNER_TOKEN_IDENTITY_AND_PINNED_INSTALLER_READONLY_PASS'
  echo 'NO_GITHUB_WRITE; NO_SERVICE_CHANGE; WRITE_PERMISSION_AND_REAL_TARGET_NOT_YET_EXERCISED'
  exit 0
fi
# R34 keeps owner, identity, immutable source, signed epoch, old-host
# fencing, DNS, private-scope, activation and rollback requirements intact.
bash "$a/r34.sh"
