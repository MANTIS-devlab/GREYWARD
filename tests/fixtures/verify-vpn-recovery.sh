#!/usr/bin/env bash
# Run as root on a disposable Linux host with wireguard-tools. The namespace
# has no external interfaces. Do not bind any physical interface to it.
set -euo pipefail
script=$(realpath "$(dirname "$0")/../../security-center/security-context/bin/greyward-vpn-recovery")
exec unshare --net bash -se -- "$script" <<'GUEST'
set -eu
ip link set lo up
ip address add 198.18.0.1/32 dev lo
for dev in proton0 sample;do
    ip link add dev "$dev" type wireguard
    wg genkey | wg set "$dev" private-key /dev/stdin
    ip link set "$dev" up
done
ip addr add 10.77.0.1/24 dev proton0
wg set sample listen-port 51820 peer "$(wg show proton0 public-key)" allowed-ips 10.77.0.1/32
wg set proton0 peer "$(wg show sample public-key)" allowed-ips 10.77.0.2/32 endpoint 198.18.0.1:443
# Move only the responder interface. Its UDP socket stays in the birth
# namespace so the inner addresses cannot shortcut over the local table.
unshare --net sleep 100 &
responder=$!
trap 'kill "$responder" 2>/dev/null || true' EXIT
for i in {1..30}; do
    if [ "$(readlink /proc/self/ns/net)" != "$(readlink /proc/$responder/ns/net)" ];then break;fi
    sleep .1
done
ip link set sample netns "$responder"
nsenter -n -t "$responder" ip addr add 10.77.0.2/24 dev sample
nsenter -n -t "$responder" ip link set sample up
python3 -I - "$1" <<'PY'
import subprocess,sys
# Substitute only NetworkManager's volatile profile and permit the non-public
# benchmark address confined to this namespace. Real kernel, wg and timers.
code=open(sys.argv[1]).read().replace("not host.is_global","str(host) != '198.18.0.1'")
scope={"__name__":"test"}
exec(compile(code,sys.argv[1],"exec"),scope)
native=scope["command"]
def command(*args):
    if args[0]=="/usr/bin/nmcli":
        return "a"*36+":wireguard:proton0:/run/NetworkManager/system-connections/ProtonVPN Test.nmconnection"
    return native(*args)
scope["command"]=command
assert scope["read_link"]().handshake==0
ping=subprocess.Popen(["ping","-n","-i","1","-w","60","10.77.0.2"],stdout=subprocess.DEVNULL)
try:
    scope["recover"]()
    state=scope["read_link"]()
    assert state.handshake and state.received and state.port==51820, state[4:]
    subprocess.run(["ping","-n","-c","1","-W","2","10.77.0.2"],check=True)
    scope["recover"]()
    assert scope["read_link"]().port==51820
finally:
    ping.terminate()
    ping.wait(timeout=3)
PY
GUEST
