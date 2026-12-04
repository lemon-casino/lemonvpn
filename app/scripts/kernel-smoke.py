"""Exercise the packaged sidecar and pinned kernel over loopback only."""
import argparse
import base64
import contextlib
import ctypes
import hashlib
import http.client
import json
import os
import re
import shutil
import signal
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from queue import Queue

LOOPBACK = "127.0.0.1"
SERVER_NAME = "lemonvpn-socks-fixture.test"


def read_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise EOFError("unexpected end of fixture connection")
        data.extend(chunk)
    return bytes(data)


class Bootstrap(socketserver.BaseRequestHandler):
    def handle(self):
        query, transport = self.request
        if len(query) < 17:
            return
        end = query.index(b"\0", 12) + 1
        question = query[12:end + 4]
        kind = question[-4:-2]
        answer = b""
        if kind == b"\0\1":
            answer = b"\xc0\x0c" + question[-4:] + b"\0\0\0\x1e\0\4" + socket.inet_aton(LOOPBACK)
        header = query[:2] + b"\x81\x80\0\1\0" + bytes([bool(answer)]) + b"\0\0\0\0"
        transport.sendto(header + question + answer, self.client_address)


class SocksEcho(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        with self.server.context.wrap_socket(self.request, server_side=True) as sock:
            version, methods = read_exact(sock, 2)
            assert version == 5 and 0 in read_exact(sock, methods)
            sock.sendall(b"\x05\x00")
            version, command, _, kind = read_exact(sock, 4)
            assert (version, command) == (5, 1)
            length = read_exact(sock, 1)[0] if kind == 3 else {1: 4, 4: 16}[kind]
            read_exact(sock, length + 2)
            sock.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            while data := sock.recv(65536):
                sock.sendall(data)


@contextlib.contextmanager
def serve(server):
    if isinstance(server, socketserver.ThreadingTCPServer):
        server.daemon_threads = True
    with server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


def request(port, path, method="GET", value=None):
    connection = http.client.HTTPConnection(LOOPBACK, port, timeout=10)
    try:
        connection.request(method, path, json.dumps(value) if value is not None else None,
                           {"Content-Type": "application/json", "Connection": "close"})
        response = connection.getresponse()
        return response.status, json.loads(response.read())
    finally:
        connection.close()


def share(proxy):
    return "mihomo://" + base64.urlsafe_b64encode(json.dumps(proxy).encode()).decode().rstrip("=")


def echo(port):
    with socket.create_connection((LOOPBACK, port), timeout=12) as conn:
        conn.sendall(b"\x05\x01\x00")
        assert read_exact(conn, 2) == b"\x05\x00"
        conn.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01\x20\x20")
        reply = read_exact(conn, 4)
        assert reply[1] == 0, reply
        lengths = {1: 4, 4: 16}
        length = read_exact(conn, 1)[0] if reply[3] == 3 else lengths[reply[3]]
        read_exact(conn, length + 2)
        payload = "Mihomo 回环测试".encode()
        conn.sendall(payload)
        assert read_exact(conn, len(payload)) == payload


def wait_for(condition, explanation, seconds=20):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if result := condition():
            return result
        time.sleep(0.1)
    raise AssertionError(explanation)


def wait_for_engine(log, process):
    def listening():
        output = log.read_text(errors="replace")
        assert process.poll() is None, output
        match = re.search(r"listening on http://127\.0\.0\.1:(\d+)", output)
        return int(match[1]) if match else None
    return wait_for(listening, "sidecar startup timeout")


def child_kernel(parent, binary):
    if os.name == "nt":
        class PROCESSENTRY32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", ctypes.c_uint32),
                ("cntUsage", ctypes.c_uint32),
                ("th32ProcessID", ctypes.c_uint32),
                ("th32DefaultHeapID", ctypes.c_void_p),
                ("th32ModuleID", ctypes.c_uint32),
                ("cntThreads", ctypes.c_uint32),
                ("th32ParentProcessID", ctypes.c_uint32),
                ("pcPriClassBase", ctypes.c_long),
                ("dwFlags", ctypes.c_uint32),
                ("szExeFile", ctypes.c_wchar * 260),
            ]

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateToolhelp32Snapshot.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
        kernel32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
        kernel32.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.POINTER(PROCESSENTRY32W)]
        kernel32.Process32FirstW.restype = ctypes.c_int
        kernel32.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.POINTER(PROCESSENTRY32W)]
        kernel32.Process32NextW.restype = ctypes.c_int
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]

        TH32CS_SNAPPROCESS = 0x00000002
        INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
        snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if not snap or snap == INVALID_HANDLE_VALUE:
            raise ctypes.WinError(ctypes.get_last_error())
        matches = []
        try:
            entry = PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
            ok = kernel32.Process32FirstW(snap, ctypes.byref(entry))
            target_name = binary.name.lower()
            while ok:
                if entry.th32ParentProcessID == parent and entry.szExeFile.lower() == target_name:
                    matches.append(int(entry.th32ProcessID))
                ok = kernel32.Process32NextW(snap, ctypes.byref(entry))
        finally:
            kernel32.CloseHandle(snap)
    else:
        rows = subprocess.check_output(["ps", "-axo", "pid=,ppid=,command="],
                                       text=True, timeout=10).splitlines()
        fields = [parts for row in rows if len(parts := row.split(None, 2)) == 3]
        matches = [int(pid) for pid, ppid, command in fields
                   if ppid == str(parent) and command.startswith(str(binary) + " ")]
    assert len(matches) <= 1, matches
    return next(iter(matches), None)


def suspend_kernel(pid):
    if os.name == "nt":
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_int
        ntdll = ctypes.WinDLL("ntdll")
        ntdll.NtSuspendProcess.argtypes = [ctypes.c_void_p]
        ntdll.NtSuspendProcess.restype = ctypes.c_long
        handle = kernel32.OpenProcess(0x0800, False, pid)
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            assert ntdll.NtSuspendProcess(handle) == 0, "could not suspend owned test kernel"
        finally:
            kernel32.CloseHandle(handle)
    else:
        os.kill(pid, signal.SIGSTOP)

def find_openssl():
    openssl = os.environ.get("LEMONVPN_SMOKE_OPENSSL") or shutil.which("openssl")
    if openssl:
        return openssl
    if os.name == "nt":
        git = shutil.which("git")
        if git:
            root = Path(git).resolve().parent.parent
            for rel in ("usr/bin/openssl.exe", "mingw64/bin/openssl.exe", "bin/openssl.exe"):
                candidate = root / rel
                if candidate.is_file():
                    return str(candidate)
    return None

def create_tls_server(data):
    openssl = find_openssl()
    assert openssl, "OpenSSL is required to generate the local TLS fixture"
    config = data / "openssl.cnf"
    config.write_text("[req]\ndistinguished_name=dn\n[dn]\n", encoding="ascii")
    cert, key = data / "cert.pem", data / "key.pem"
    subprocess.run([openssl, "req", "-config", str(config), "-x509", "-nodes", "-newkey", "rsa:2048",
                    "-keyout", str(key), "-out", str(cert), "-days", "2", "-subj", f"/CN={SERVER_NAME}",
                    "-addext", f"subjectAltName=DNS:{SERVER_NAME}"], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    return context, fingerprint


def run(engine, resources):
    manifest = json.loads((resources / "mihomo.manifest.json").read_text(encoding="utf-8"))
    kernel = resources / manifest["binary"]
    assert hashlib.sha256(kernel.read_bytes()).hexdigest() == manifest["executableSha256"]
    assert manifest["version"] in subprocess.check_output([str(kernel), "-v"], text=True, timeout=10)

    with tempfile.TemporaryDirectory(prefix="lemonvpn-kernel-ci-") as directory, contextlib.ExitStack() as stack:
        data = Path(directory)
        bootstrap = stack.enter_context(serve(socketserver.UDPServer((LOOPBACK, 0), Bootstrap)))
        socks = stack.enter_context(serve(socketserver.ThreadingTCPServer((LOOPBACK, 0), SocksEcho)))
        socks.context, fingerprint = create_tls_server(data)
        names = Queue()
        socks.context.set_servername_callback(lambda _sock, name, _context: names.put(name))
        proxy = {"name": "fixture", "type": "socks5", "server": SERVER_NAME,
                 "port": socks.server_address[1], "tls": True, "fingerprint": fingerprint}
        rules = data / "rules-runtime"
        rules.mkdir()
        document = json.dumps({"bootstrap": [f"udp://{LOOPBACK}:{bootstrap.server_address[1]}"]}).encode()
        digest = hashlib.sha256(document).hexdigest()
        (rules / (digest + ".json")).write_bytes(document)
        (rules / "active").write_text(digest, encoding="ascii")
        (data / "config.dae").write_text(
            "node {\n" + f"  fixture: '{share(proxy)}'\n" + "}\n"
            "group {\n  via {\n    filter: name('fixture')\n    policy: fixed(0)\n  }\n}\n"
            "routing {\n  fallback: via\n}\n", encoding="utf-8")
        env = dict(os.environ, LEMONVPN_DATA_DIR=str(data), LEMONVPN_ENGINE_PORT="0",
                   LEMONVPN_RESOURCE_DIR=str(resources), LEMONVPN_PARENT_PID=str(os.getpid()))
        log = data / "sidecar.log"
        with log.open("wb") as output:
            process = subprocess.Popen([str(engine)], env=env, stdout=output, stderr=output)
            original = None
            replacement = None
            try:
                port = wait_for_engine(log, process)
                wait_for(lambda: request(port, "/health/kernel")[0] == 200, "Mihomo health check did not become ready")
                blocked = {**proxy, "dialer-proxy": "missing-front"}
                status, body = request(port, "/api/v1/nodes", "POST", {"name": "blocked", "link": share(blocked)})
                assert status == 422 and "dialer-proxy" in json.dumps(body), (status, body)
                echo(port)
                assert names.get(timeout=5) == SERVER_NAME
                echo(port)
                assert names.get(timeout=5) == SERVER_NAME
                original = child_kernel(process.pid, kernel)
                assert original is not None, "could not identify owned kernel"
                suspend_kernel(original)
                wait_for(lambda: request(port, "/health/kernel")[0] == 503,
                         "hung protocol kernel still reports healthy")
                wait_for(lambda: request(port, "/health/kernel")[0] == 200,
                         "hung protocol kernel did not recover", seconds=30)
                replacement = child_kernel(process.pid, kernel)
                assert replacement is not None and replacement != original
                echo(port)
                assert names.get(timeout=5) == SERVER_NAME
            except Exception:
                print(log.read_text(errors="replace"))
                for journal in (data / "logs").glob("engine*"):
                    print(journal.read_text(encoding="utf-8", errors="replace"))
                raise
            finally:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
                for pid in (original, replacement):
                    if pid is not None:
                        try:
                            os.kill(pid, signal.SIGTERM if os.name == "nt" else signal.SIGKILL)
                        except OSError:
                            pass
    print("Pinned Mihomo: binary checksum, controller/listener health, import guard and verified TLS echo and watchdog recovery passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("engine", type=lambda path: Path(path).resolve())
    parser.add_argument("resources", type=lambda path: Path(path).resolve())
    args = parser.parse_args()
    run(args.engine, args.resources)
