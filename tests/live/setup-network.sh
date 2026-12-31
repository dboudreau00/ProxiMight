#!/bin/bash
# Turns a fresh Linux VM into the ProxiMight lab network. Run as root, with
# labnet.py beside this file. The VM must be on an isolated segment: it takes
# over addresses and turns the system resolver off.
#
#   setup-network.sh [interface]     default: the first one that is not loopback
set -euo pipefail

IF=${1:-$(ls /sys/class/net | grep -vx lo | head -1)}
HERE=$(cd "$(dirname "$0")" && pwd)

mkdir -p /opt/pmxlab /etc/pmxlab /var/log/pmxlab
install -m 755 "$HERE/labnet.py" /opt/pmxlab/labnet.py

if [ ! -f /etc/pmxlab/proxy.pem ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
        -keyout /etc/pmxlab/proxy.key -out /etc/pmxlab/proxy.pem \
        -subj /CN=proxy-a.lab.test \
        -addext 'subjectAltName=DNS:proxy-a.lab.test,DNS:alpha.lab.test,IP:10.77.0.2'
fi

# Runs before every start of the service, so the addresses survive a reboot.
cat > /opt/pmxlab/net.sh <<NET
#!/bin/bash
set -e
ip link set $IF up
ip link set lo up
for a in 10.77.0.1 10.77.0.2 10.77.0.3; do ip addr replace \$a/24 dev $IF; done
ip -6 addr replace fd77::1/64 dev $IF nodad
for a in 203.0.113.10 203.0.113.20 203.0.113.30; do ip addr replace \$a/32 dev lo; done
ip -6 addr replace 2001:db8:113::10/128 dev lo nodad
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
mkdir -p /run/pmxlab
NET
chmod 755 /opt/pmxlab/net.sh

cat > /etc/systemd/system/pmxlab.service <<'UNIT'
[Unit]
Description=ProxiMight live lab network
After=network-pre.target

[Service]
ExecStartPre=/opt/pmxlab/net.sh
ExecStart=/usr/bin/python3 -u /opt/pmxlab/labnet.py
Restart=always
RestartSec=1

[Install]
WantedBy=multi-user.target
UNIT

# It would hold port 53.
systemctl disable --now systemd-resolved 2>/dev/null || true
systemctl daemon-reload
systemctl enable pmxlab
systemctl restart pmxlab
sleep 2
systemctl is-active pmxlab
