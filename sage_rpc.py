"""Sage wallet RPC client for Chia silent payments.

How Sage's RPC TLS works (sage-rpc, ``load_rustls_config`` / ``WalletCertVerifier``):
Sage listens on 127.0.0.1 and uses ONE certificate, ``ssl/wallet.crt`` with
``ssl/wallet.key`` in its data directory, for both directions. The server
presents ``wallet.crt``, and it accepts a client only if the client presents
that same certificate (and so proves it holds ``wallet.key``).

That certificate is issued by the public "Chia CA", whose private key is
published with the Chia software, for the name ``chia.net``. Checking it the
usual way would therefore fail (the name is not ``127.0.0.1``) and, if the name
check were skipped, would prove nothing (anyone can issue a certificate under
that CA). So CA and hostname verification are off (``session.verify = False``),
exactly as in Sage's own client, and the server is authenticated by PINNING
instead: the certificate it presents must be byte-for-byte the local
``wallet.crt`` (SHA-256 fingerprint). Only a process that holds ``wallet.key``
can complete a handshake with that certificate, so a connection that succeeds
reaches the Sage instance these files belong to. A server presenting any other
certificate is refused before a request is sent.
"""

import hashlib
import os
import re
import ssl

import requests
from requests.adapters import HTTPAdapter

DEFAULT_URL = "https://127.0.0.1:9257"
DEFAULT_DATA_DIR = os.path.expanduser("~/.local/share/com.rigidnetwork.sage")
DEFAULT_CERT = os.path.join(DEFAULT_DATA_DIR, "ssl", "wallet.crt")
DEFAULT_KEY = os.path.join(DEFAULT_DATA_DIR, "ssl", "wallet.key")

_PEM_CERT = re.compile(
    r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.DOTALL
)


def certificate_fingerprint(cert_path: str) -> str:
    """SHA-256 fingerprint (hex) of the first certificate in a PEM file.

    Raises ``OSError`` if the file cannot be read and ``ValueError`` if it holds
    no certificate. Reads the certificate only, never the key.
    """
    with open(cert_path, "r") as f:
        match = _PEM_CERT.search(f.read())
    if match is None:
        raise ValueError(f"no certificate found in {cert_path}")
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(match.group(0))).hexdigest()


class _PinnedServerCertAdapter(HTTPAdapter):
    """Transport that accepts only a server presenting the certificate in ``cert_path``.

    urllib3 compares the SHA-256 fingerprint of the certificate the server
    presents with ``assert_fingerprint`` during the handshake and raises
    ``SSLError`` on a mismatch. The fingerprint is read from the file when the
    first request is sent, so a missing certificate is an error at that point
    (``OSError`` / ``ValueError``), never an unpinned connection.
    """

    def __init__(self, cert_path: str):
        self._cert_path = cert_path
        self._pinned = False
        self._pool_args = None
        super().__init__()

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        # Remember the pool settings so send() can rebuild the pool with the pin.
        self._pool_args = (connections, maxsize, block)
        super().init_poolmanager(connections, maxsize, block=block, **pool_kwargs)

    def send(self, request, *args, **kwargs):
        if not self._pinned:
            connections, maxsize, block = self._pool_args
            self.init_poolmanager(
                connections,
                maxsize,
                block=block,
                assert_fingerprint=certificate_fingerprint(self._cert_path),
            )
            self._pinned = True
        return super().send(request, *args, **kwargs)


class SageRPC:
    """HTTPS client for Sage wallet RPC with TLS client certificate auth.

    The client certificate authenticates this process to Sage; the same
    certificate is the pin that authenticates Sage to this process (see the
    module docstring).
    """

    def __init__(self, url=None, cert_path=None, key_path=None):
        self.url = url or os.environ.get("SAGE_RPC_URL", DEFAULT_URL)
        cert = cert_path or os.environ.get("SAGE_CERT_PATH", DEFAULT_CERT)
        key = key_path or os.environ.get("SAGE_KEY_PATH", DEFAULT_KEY)
        self.session = requests.Session()
        self.session.cert = (cert, key)
        # CA and hostname verification are meaningless for Sage's certificate
        # (public Chia CA key, name "chia.net"; module docstring), so they are
        # off for THIS session only. The server is authenticated by the pinned
        # certificate below instead. No warning filter is installed: urllib3
        # treats a fingerprint-pinned connection as verified.
        self.session.verify = False
        self.session.mount("https://", _PinnedServerCertAdapter(cert))

    def call(self, endpoint: str, data: dict | None = None) -> dict:
        resp = self.session.post(f"{self.url}/{endpoint}", json=data or {})
        resp.raise_for_status()
        return resp.json()

    def get_keys(self) -> dict:
        return self.call("get_keys")

    def login(self, fingerprint: int) -> dict:
        return self.call("login", {"fingerprint": fingerprint})

    def get_secret_key(self, fingerprint: int) -> dict:
        return self.call("get_secret_key", {"fingerprint": fingerprint})

    def get_coins(self, limit: int = 50, offset: int = 0) -> dict:
        return self.call("get_coins", {
            "offset": offset,
            "limit": limit,
            "sort_mode": "amount",
            "filter_mode": "selectable",
            "ascending": False,
        })

    def get_sync_status(self) -> dict:
        return self.call("get_sync_status")

    def send_xch(self, address: str, amount: int, fee: int = 0,
                 memos: list[str] | None = None) -> dict:
        return self.call("send_xch", {
            "address": address,
            "amount": amount,
            "fee": fee,
            "memos": memos or [],
            "auto_submit": True,
        })

    def submit_transaction(self, spend_bundle_json: dict) -> dict:
        return self.call("submit_transaction", {
            "spend_bundle": spend_bundle_json,
        })
