#!/usr/bin/env bash
# Prepares a fresh Debian 13 arm64 virtual machine for evaluation/live-study.mjs visit.
# Run INSIDE the VM: sudo bash evaluation/live/setup-vm.sh
# Installs Chromium and Node.js, uses 1.1.1.1 for DNS (Taiwanese resolvers suspend listed
# domains), turns IPv6 off and drops new outgoing connections to private networks, so
# pages in the VM cannot reach the host, the router or other devices.
set -euo pipefail

NODE_VERSION=v24.24.0
NODE_SHA256=1d72b6c0f94bed300f455af7a57c373b1b899cf6768c51176b336a200db5de31

[ "$(uname -s)" = Linux ] || { echo '只能在 Linux VM 裡執行。' >&2; exit 1; }
systemd-detect-virt --vm --quiet || { echo '偵測不到虛擬機，已停止。' >&2; exit 1; }
[ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ] || { echo '請以一般使用者執行：sudo bash evaluation/live/setup-vm.sh' >&2; exit 1; }
[ "$(uname -m)" = aarch64 ] || { echo '目前只支援 arm64（Apple 晶片 Mac 上的 VM）。' >&2; exit 1; }

project=$(cd "$(dirname "$0")/../.." && pwd)

# Allow updates again when the script is run a second time.
systemctl stop nftables 2>/dev/null || true

apt-get update
DEBIAN_FRONTEND=noninteractive apt-get full-upgrade -y
DEBIAN_FRONTEND=noninteractive apt-get install -y chromium fonts-noto-cjk nftables curl ca-certificates xz-utils iputils-ping

if [ "$(/usr/local/bin/node -v 2>/dev/null || true)" != "$NODE_VERSION" ]; then
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  curl -fsSL -o "$tmp/node.tar.xz" "https://nodejs.org/dist/$NODE_VERSION/node-$NODE_VERSION-linux-arm64.tar.xz"
  echo "$NODE_SHA256  $tmp/node.tar.xz" | sha256sum -c -
  tar -xJf "$tmp/node.tar.xz" -C /usr/local --strip-components=1 --no-same-owner
fi

sudo -u "$SUDO_USER" env PATH=/usr/local/bin:/usr/bin:/bin npm --prefix "$project" ci --ignore-scripts --no-audit --no-fund

printf 'net.ipv6.conf.all.disable_ipv6 = 1\nnet.ipv6.conf.default.disable_ipv6 = 1\n' > /etc/sysctl.d/90-scamsense-live.conf
sysctl --quiet -p /etc/sysctl.d/90-scamsense-live.conf

chattr -i /etc/resolv.conf 2>/dev/null || true
rm -f /etc/resolv.conf
printf 'nameserver 1.1.1.1\nnameserver 1.0.0.1\n' > /etc/resolv.conf
chattr +i /etc/resolv.conf

cat > /etc/nftables.conf <<'NFT'
#!/usr/sbin/nft -f
flush ruleset
table inet scamsense_live {
  chain input {
    type filter hook input priority 0; policy drop;
    iif lo accept
    ct state established,related accept
    udp sport 67 udp dport 68 accept
    tcp dport 22 accept
  }
  chain output {
    type filter hook output priority 0; policy accept;
    oif lo accept
    ct state established,related accept
    udp sport 68 udp dport 67 accept
    ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4 } drop
  }
}
NFT
nft -c -f /etc/nftables.conf
systemctl enable nftables
systemctl restart nftables

getent ahostsv4 example.com >/dev/null || { echo 'DNS 無法使用，請檢查 VM 的網路。' >&2; exit 1; }
echo '設定完成。接著以一般使用者執行：node evaluation/live-study.mjs check'
