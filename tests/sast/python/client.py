import ssl

import httpx
import OpenSSL
import requests
import requests as rq
import urllib3


def fetch(url, deadline, options):
    # ruleid: python-disabled-tls-check
    requests.get(url, verify=False, timeout=5)
    # ruleid: python-disabled-tls-check
    rq.post(url, json={}, verify=False, timeout=1)
    # ok: python-disabled-tls-check
    requests.get(url, verify="/etc/ssl/certs/internal.pem", timeout=5)
    # ruleid: python-requests-timeout
    requests.get(url)
    # ruleid: python-requests-timeout
    requests.post(url, timeout=None)
    # ok: python-requests-timeout
    requests.get(url, timeout=deadline)
    # ok: python-requests-timeout
    requests.post(url, **options)
    # ruleid: python-httpx-tls
    httpx.AsyncClient(verify=False)
    # ok: python-httpx-tls
    httpx.Client(verify=ssl.create_default_context())
    # ruleid: python-httpx-timeout
    httpx.get(url, timeout=None)
    # ok: python-httpx-timeout
    httpx.get(url)
    # ruleid: python-urllib3-tls
    urllib3.PoolManager(cert_reqs=ssl.CERT_NONE)
    # ruleid: python-urllib3-tls
    urllib3.PoolManager(cert_reqs="CERT_NONE")
    # ok: python-urllib3-tls
    urllib3.PoolManager(cert_reqs="CERT_REQUIRED")


def contexts(sock):
    # ruleid: python-legacy-tls-protocol
    ssl.SSLContext(ssl.PROTOCOL_TLSv1_1)
    # ok: python-legacy-tls-protocol
    ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # ruleid: python-openssl-legacy-method
    OpenSSL.SSL.Context(OpenSSL.SSL.TLSv1_METHOD)
    # ok: python-openssl-legacy-method
    OpenSSL.SSL.Context(OpenSSL.SSL.TLS_CLIENT_METHOD)
    # ruleid: python-implicit-tls-version
    ssl.wrap_socket(sock)
    # ok: python-implicit-tls-version
    ssl.wrap_socket(sock, ssl_version=ssl.PROTOCOL_TLSv1_2)
    # ruleid: python-unverified-context
    ssl._create_unverified_context()
    # ok: python-unverified-context
    ssl.create_default_context()


# ruleid: python-legacy-tls-default
def connect(ctx, version=ssl.PROTOCOL_TLSv1):
    return ctx


# ok: python-legacy-tls-default
def reconnect(ctx, version=None):
    return ctx
