"""Run against a host shared library: python3 peer_verify.py zig-out/lib/libsoftether.so"""
import ctypes as C
import pathlib
import socket
import ssl
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
import time

lib = C.CDLL(sys.argv[1])
ptr, text = C.c_void_p, C.c_char_p
lib.softether_create_anonymous.argtypes = [text, C.c_uint16, text]
lib.softether_create_anonymous.restype = ptr
lib.softether_configure_strict_trust.argtypes = [ptr, text, text, text]
lib.softether_configure_strict_trust.restype = C.c_bool
for name in ('connect', 'get_last_error', 'destroy'):
    getattr(lib, 'softether_' + name).argtypes = [ptr]


def check(ctx, ca, host, pin, expected, raw=False, stall=False):
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        listener.settimeout(4)
        received = []

        def serve():
            sock, _ = listener.accept()
            with sock:
                sock.settimeout(4)
                if stall:
                    # No TLS response; exercise the configured read timeout and poll deadline.
                    time.sleep(32)
                    return
                if raw:  # EOF before any certificate was presented
                    return
                try:
                    with ctx.wrap_socket(sock, server_side=True) as tls:
                        received.append(tls.recv(4096))
                except (ssl.SSLError, BrokenPipeError, ConnectionResetError):
                    pass  # client rejected the chain or identity

        pool = ThreadPoolExecutor(max_workers=1)
        serving = pool.submit(serve)
        client = lib.softether_create_anonymous(b'127.0.0.1', listener.getsockname()[1], b'test')
        assert client
        try:
            assert lib.softether_configure_strict_trust(client, host, ca, pin)
            if stall:
                lib.softether_set_connect_timeout.argtypes = [ptr, C.c_uint32]
                lib.softether_set_connect_timeout(client, 100)
            result = lib.softether_connect(client)
            assert result == expected, (host, result, expected)
            assert lib.softether_get_last_error(client) == expected
        finally:
            lib.softether_destroy(client)
            pool.shutdown()
            serving.result()
        assert not any(received), 'application data sent to unverified peer'


with tempfile.TemporaryDirectory() as tmp:
    cert, key = [pathlib.Path(tmp) / s for s in ('cert.pem', 'key.pem')]
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                    '-keyout', str(key), '-out', str(cert)], check=True, stderr=subprocess.DEVNULL)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    check(ctx, b'', b'localhost', b'00' * 32, -13)
    check(ctx, cert.read_bytes(), b'wrong.invalid', b'', -13)
    check(ctx, cert.read_bytes(), b'localhost', b'', -4, raw=True)
    check(ctx, cert.read_bytes(), b'localhost', b'', -4, stall=True)
    print('peer verification ABI: wrong pin, wrong SAN, transport EOF and timeout passed')
