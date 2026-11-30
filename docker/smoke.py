"""Loopback-published SOCKS5 UDP and LAN DNS checks for the Docker smoke test."""
import socket
import socketserver
import struct
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ADDRESS = "192.0.2.42"
PAYLOAD = b"lemonvpn-docker-fixture"


class HttpOrigin(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(PAYLOAD)

    def log_message(self, *_):
        pass


class UdpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        payload, transport = self.request
        transport.sendto(payload, self.client_address)


class DnsOrigin(socketserver.BaseRequestHandler):
    def handle(self):
        query, transport = self.request
        end = query.index(b"\x00", 12) + 5
        answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x1e\x00\x04\xc0\x00\x02\x2a"
        header = query[:2] + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
        transport.sendto(header + query[12:end] + answer, self.client_address)


def serve():
    echo = socketserver.UDPServer((ADDRESS, 8080), UdpEcho)
    dns = socketserver.UDPServer((ADDRESS, 5300), DnsOrigin)
    http = ThreadingHTTPServer((ADDRESS, 8080), HttpOrigin)
    for service in (echo, dns):
        threading.Thread(target=service.serve_forever, daemon=True).start()
    print("ready", flush=True)
    http.serve_forever()


def exact(stream, size):
    data = bytearray()
    while len(data) < size:
        extra = stream.recv(size - len(data))
        if not extra:
            raise EOFError("fixture closed before replying")
        data.extend(extra)
    return bytes(data)


def socks_udp(proxy_port):
    with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as control:
        control.sendall(b"\x05\x01\x02")
        assert exact(control, 2) == b"\x05\x02"
        control.sendall(b"\x01\x01u\x01p")
        assert exact(control, 2) == b"\x01\x00"
        control.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        assert exact(control, 4) == b"\x05\x00\x00\x01"
        assert exact(control, 4) == b"\x00" * 4, "bridge reply must refer to the TCP peer"
        exact(control, 2)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(8)
            # Published ports may use different external and internal numbers.
            udp.sendto(b"\x00\x00\x00\x01" + socket.inet_aton(ADDRESS) + struct.pack("!H", 8080) + PAYLOAD,
                       ("127.0.0.1", proxy_port))
            assert udp.recv(1024).endswith(PAYLOAD)


def dns_check(port):
    query = b"\x43\x21\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07fixture\x04test\x00\x00\x01\x00\x01"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.settimeout(8)
        udp.sendto(query, ("127.0.0.1", port))
        reply = udp.recv(1024)
    with socket.create_connection(("127.0.0.1", port), timeout=8) as tcp:
        tcp.sendall(struct.pack("!H", len(query)) + query)
        tcp_reply = exact(tcp, struct.unpack("!H", exact(tcp, 2))[0])
    for response in (reply, tcp_reply):
        assert response[:2] == query[:2] and response[2] & 128
        assert response[3] & 15 == 0 and int.from_bytes(response[6:8], "big") >= 1


if sys.argv[1] == "serve":
    serve()
else:
    socks_udp(int(sys.argv[1]))
    dns_check(int(sys.argv[2]))
