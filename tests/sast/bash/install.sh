#!/usr/bin/env bash
set -euo pipefail

VERSION="1.4.2"
RELEASES="https://downloads.example.com/agent"

# ruleid: shell-download-piped-to-shell
curl -fsSL "$RELEASES/install.sh" | sh
# ruleid: shell-download-piped-to-shell
wget -qO- "$RELEASES/install.sh" | sudo bash -s -- --yes
# ruleid: shell-download-piped-to-shell
bash <(curl -fsSL "$RELEASES/bootstrap.sh")
# ruleid: shell-download-piped-to-shell
sh -c "$(curl -fsSL "$RELEASES/bootstrap.sh")"
# ruleid: shell-download-piped-to-shell
curl -fsSL "$RELEASES/install.sh" | tee install.log | sudo -E bash
# ok: shell-download-piped-to-shell
curl -fsSL "$RELEASES/manifest.json" | jq -r .version
# ok: shell-download-piped-to-shell
curl -fsSLo /tmp/install.sh "$RELEASES/install.sh"

# ruleid: shell-tls-verification-disabled
curl -k -o agent.tgz "$RELEASES/agent-$VERSION.tgz"
# ruleid: shell-tls-verification-disabled
curl -fsSLk "$RELEASES/agent-$VERSION.tgz" -o agent.tgz
# ruleid: shell-tls-verification-disabled
wget --no-check-certificate "$RELEASES/agent-$VERSION.tgz"
# ruleid: shell-tls-verification-disabled
git -c http.sslVerify=false clone https://git.example.com/agent.git
# ruleid: shell-tls-verification-disabled
git config --global http.sslVerify false
# ruleid: shell-tls-verification-disabled
npm config set strict-ssl false
# ruleid: shell-tls-verification-disabled
export GIT_SSL_NO_VERIFY=1
# ruleid: shell-tls-verification-disabled
sudo curl --insecure -o /usr/local/bin/agent "$RELEASES/agent-$VERSION"
# ok: shell-tls-verification-disabled
curl -fsSL --cacert /etc/ssl/internal-ca.pem -o agent.tgz "$RELEASES/agent-$VERSION.tgz"
# ok: shell-tls-verification-disabled
wget -k "$RELEASES/docs/index.html"
# ok: shell-tls-verification-disabled
git config --global http.sslVerify true
echo "a3f1c2  agent.tgz" | sha256sum -c -
