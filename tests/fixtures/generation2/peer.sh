# Run inside the isolated qualification guest on its dedicated lab profile.
set -eu
systemd-detect-virt --vm --quiet
test "$(nmcli -g GENERAL.CONNECTION device show prtnqa)" = privateqa
test "$(nmcli -g ipv4.addresses connection show privateqa)" = 10.77.0.2/24
test -z "$(wg show prtnqa peers)"
umask 077
ip netns add dnspeer
ip link add labwg type wireguard
wg genkey | wg set labwg private-key /dev/stdin listen-port 53421 \
    peer "$(wg show prtnqa public-key)" allowed-ips 10.77.0.2/32
wg set prtnqa peer "$(wg show labwg public-key)" allowed-ips 10.77.0.1/32 endpoint 127.0.0.1:53421
ip link set labwg netns dnspeer
ip -n dnspeer address add 10.77.0.1/24 dev labwg
ip -n dnspeer link set labwg up
systemd-run --unit=qa-dns -p NetworkNamespacePath=/run/netns/dnspeer \
    /usr/bin/python3 -I /usr/local/share/labdns.py
