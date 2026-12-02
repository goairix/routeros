"""Small TCP/UDP echo for checking the actual provider and stable client flows."""
import json
import socket
import sys
import threading


def serve(sock, tag):
    if sock.type == socket.SOCK_DGRAM:
        while True:
            data, peer = sock.recvfrom(256)
            sock.sendto(tag + data, peer)
    else:
        sock.listen()
        while True:
            conn, _ = sock.accept()
            threading.Thread(target=echo, args=(conn, tag), daemon=True).start()


def echo(conn, tag):
    with conn:
        while data := conn.recv(256):
            conn.sendall(tag + data)


def server(tag):
    for af in (socket.AF_INET, socket.AF_INET6):
        for typ in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            for h in (1, 2, 3):
                addr = f"198.51.100.{h}" if af == socket.AF_INET else f"2001:db8:f::{h}"
                sock = socket.socket(af, typ)
                sock.bind((addr, 8888))
                threading.Thread(
                    target=serve, args=(sock, tag.encode()), daemon=True
                ).start()
    print("ready", flush=True)
    sys.stdin.read()


def client():
    flows = {}
    for request in sys.stdin:
        family, proto, host, port = key = tuple(json.loads(request))
        try:
            if key not in flows:
                s = socket.socket(
                    socket.AF_INET if family == 4 else socket.AF_INET6,
                    socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM,
                )
                if family == 6:
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                s.settimeout(0.45)
                s.bind(("", port))
                s.connect((host, 8888))
                flows[key] = s
            flows[key].sendall(b"x")
            reply = flows[key].recv(16).decode()
        except OSError:
            reply = "unreachable"
        print(reply, flush=True)


if __name__ == "__main__":
    if len(sys.argv) == 2:
        server(sys.argv[1])
    else:
        client()
