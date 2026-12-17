"""One fixed A response inside the disposable WireGuard peer namespace."""
import socket
import struct

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
    server.bind(("10.77.0.1", 53))
    while True:
        data, peer = server.recvfrom(1024)
        if (peer[0] != "10.77.0.2" or len(data) < 26
                or data[12:22].lower() != b"\x03lab\x04test\0"):
            continue
        answer = data[22:26] == b"\0\1\0\1"
        reply = data[:2] + struct.pack("!5H", 0x8180, 1, int(answer), 0, 0) + data[12:26]
        if answer:
            reply += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 1, 4) + socket.inet_aton("192.0.2.17")
        server.sendto(reply, peer)
