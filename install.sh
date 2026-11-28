#!/usr/bin/env bash
# Public code only. Requires GitHub owner auth and enrolled local confirmation.
set -Eeuo pipefail
umask 077
[[ $EUID -eq 0 ]] || { echo 'Use root on a dedicated NEW VPS.' >&2; exit 1; }
[[ $(cat /proc/1/comm) == systemd ]] || { echo 'A real systemd VPS is required.' >&2; exit 1; }
grep -Eq '^ID="?ubuntu"?$' /etc/os-release
grep -Eq '^VERSION_ID="?24\.04"?$' /etc/os-release
if [[ ! -d /root/.genius-r21-handoff ]]; then
  for p in /opt/genius-phone-enrollment /etc/genius-phone-boot-r1 /var/lib/genius-phone-enrollment /opt/genius-vpn-web-v14; do
    [[ ! -e "$p" && ! -L "$p" ]] || { echo 'Existing deployment: stopped.' >&2; exit 1; }
  done
fi
# Install only prerequisites before owner/identity confirmation, not VPN.
apt-get update
apt-get install -y --no-install-recommends gh curl ca-certificates python3
a=$(mktemp -d /run/genius-r23-auth-XXXXXXXX)
trap 'rm -rf -- "$a"' EXIT
unset GH_TOKEN GITHUB_TOKEN GH_ENTERPRISE_TOKEN GITHUB_ENTERPRISE_TOKEN
export GENIUS_R23_AUTH_ROOT="$a" GH_CONFIG_DIR="$a/gh" GIT_CONFIG_GLOBAL="$a/gitconfig" GIT_CONFIG_NOSYSTEM=1
mkdir -m700 "$GH_CONFIG_DIR"
: > "$GIT_CONFIG_GLOBAL"
echo 'Approve the owner GitHub login in your browser. Never share the login code.'
gh auth login --hostname github.com --web --git-protocol https --scopes workflow --insecure-storage
readonly REPO=nurulplayconsole-svg/genius-vpn-android
gh api --hostname github.com "repos/$REPO/contents/migration/r25/identity_confirmation.py?ref=7ba5f3b341bc7318ab76571f47209f8f1547545e" --jq .content | base64 -d > "$a/identity.py"
printf '%s  %s\n' 6cb0b8d6ac2bda757e5b19ba037e7e7b6f1be256d673ca313be504176bc657ef "$a/identity.py" | sha256sum -c -
python3 -B "$a/identity.py" confirm
gh api --hostname github.com "repos/$REPO/contents/migration/install-r23.sh?ref=1a8b481850acd7a9cd1c6c3c14b969b65a0790a7" --jq .content | base64 -d > "$a/r23.sh"
printf '%s  %s\n' 3a005e823b70030792769a4fb1dbc76356808bb55350162830bc46c4cf9d73dc "$a/r23.sh" | sha256sum -c -
bash "$a/r23.sh"
