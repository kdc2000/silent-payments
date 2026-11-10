"""Unit tests for the Sage wallet RPC client."""

import pytest
import requests
from unittest.mock import MagicMock, patch

from sage_rpc import SageRPC, DEFAULT_URL


def mock_response(json_data, status_code=200):
    """Create a mock requests.Response with given JSON data and status code."""
    resp = MagicMock(spec=requests.Response)
    resp.json.return_value = json_data
    resp.status_code = status_code
    if status_code >= 400:
        resp.raise_for_status.side_effect = requests.HTTPError(
            response=resp
        )
    else:
        resp.raise_for_status.return_value = None
    return resp


class TestSageRPCInit:
    def test_sage_rpc_init_default(self):
        """SageRPC() initializes with default URL and verify=False."""
        sage = SageRPC()
        assert sage.url == DEFAULT_URL
        assert sage.session.verify is False

    def test_sage_rpc_init_custom(self):
        """SageRPC with custom params stores custom values."""
        sage = SageRPC(
            url="https://custom:1234",
            cert_path="/a.crt",
            key_path="/a.key",
        )
        assert sage.url == "https://custom:1234"
        assert sage.session.cert == ("/a.crt", "/a.key")


class TestSageRPCCalls:
    def test_get_keys(self):
        """sage.get_keys() POSTs to /get_keys with empty body."""
        sage = SageRPC()
        mock_resp = mock_response({"keys": [{"fingerprint": 123, "name": "test"}]})
        with patch.object(sage.session, "post", return_value=mock_resp) as mock_post:
            result = sage.get_keys()
        mock_post.assert_called_once_with(f"{DEFAULT_URL}/get_keys", json={})
        assert result == {"keys": [{"fingerprint": 123, "name": "test"}]}

    def test_get_secret_key(self):
        """sage.get_secret_key(123) POSTs fingerprint to /get_secret_key."""
        sage = SageRPC()
        mock_resp = mock_response({
            "secrets": {
                "mnemonic": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
                "secret_key": "00aabb",
            }
        })
        with patch.object(sage.session, "post", return_value=mock_resp) as mock_post:
            result = sage.get_secret_key(123)
        mock_post.assert_called_once_with(
            f"{DEFAULT_URL}/get_secret_key", json={"fingerprint": 123}
        )
        assert result["secrets"]["mnemonic"].startswith("abandon")

    def test_get_coins(self):
        """sage.get_coins() POSTs to /get_coins with filter_mode=selectable."""
        sage = SageRPC()
        mock_resp = mock_response({"coins": [{"coin": {"parent_coin_info": "0xaa", "puzzle_hash": "0xbb", "amount": 100}}]})
        with patch.object(sage.session, "post", return_value=mock_resp) as mock_post:
            result = sage.get_coins()
        call_data = mock_post.call_args[1]["json"]
        assert call_data["filter_mode"] == "selectable"
        assert call_data["sort_mode"] == "amount"
        assert call_data["ascending"] is False
        assert len(result["coins"]) == 1

    def test_get_spendable_coins(self):
        """sage.get_coins() returns coins with parent_coin_info, puzzle_hash, and amount."""
        sage = SageRPC()
        coin_data = {
            "coins": [{
                "coin": {
                    "parent_coin_info": "0xabcdef1234567890",
                    "puzzle_hash": "0x1122334455667788",
                    "amount": 1000000000000,
                }
            }]
        }
        mock_resp = mock_response(coin_data)
        with patch.object(sage.session, "post", return_value=mock_resp):
            result = sage.get_coins()
        coin = result["coins"][0]["coin"]
        assert "parent_coin_info" in coin
        assert "puzzle_hash" in coin
        assert "amount" in coin

    def test_call_raises_on_http_error(self):
        """sage.call() raises requests.HTTPError on 500 response."""
        sage = SageRPC()
        mock_resp = mock_response({"error": "internal"}, status_code=500)
        with patch.object(sage.session, "post", return_value=mock_resp):
            with pytest.raises(requests.HTTPError):
                sage.call("some_endpoint", {"data": 1})


class TestSageSendXch:
    def test_send_xch_basic(self):
        """sage.send_xch() POSTs to /send_xch with address, amount, fee, memos, auto_submit."""
        sage = SageRPC()
        mock_resp = mock_response({"summary": {}, "coin_spends": []})
        with patch.object(sage.session, "post", return_value=mock_resp) as mock_post:
            result = sage.send_xch("txch1abc123", 1000000, fee=100)
        mock_post.assert_called_once_with(
            f"{DEFAULT_URL}/send_xch",
            json={
                "address": "txch1abc123",
                "amount": 1000000,
                "fee": 100,
                "memos": [],
                "auto_submit": True,
            },
        )
        assert result == {"summary": {}, "coin_spends": []}

    def test_send_xch_with_memos(self):
        """sage.send_xch() includes memos in payload when provided."""
        sage = SageRPC()
        mock_resp = mock_response({"summary": {}, "coin_spends": []})
        with patch.object(sage.session, "post", return_value=mock_resp) as mock_post:
            sage.send_xch("txch1abc123", 1000, memos=["hello"])
        call_data = mock_post.call_args[1]["json"]
        assert call_data["memos"] == ["hello"]

    def test_send_xch_default_fee(self):
        """sage.send_xch() defaults fee to 0 when not specified."""
        sage = SageRPC()
        mock_resp = mock_response({"summary": {}, "coin_spends": []})
        with patch.object(sage.session, "post", return_value=mock_resp) as mock_post:
            sage.send_xch("txch1abc123", 5000)
        call_data = mock_post.call_args[1]["json"]
        assert call_data["fee"] == 0


class TestSageSubmitTransaction:
    def test_submit_transaction(self):
        """sage.submit_transaction() POSTs spend bundle to /submit_transaction."""
        sage = SageRPC()
        mock_resp = mock_response({})
        bundle_json = {"aggregated_signature": "0xaabb", "coin_spends": []}
        with patch.object(sage.session, "post", return_value=mock_resp) as mock_post:
            result = sage.submit_transaction(bundle_json)
        mock_post.assert_called_once_with(
            f"{DEFAULT_URL}/submit_transaction",
            json={"spend_bundle": {"aggregated_signature": "0xaabb", "coin_spends": []}},
        )
        assert result == {}

    def test_submit_transaction_error(self):
        """sage.submit_transaction() raises HTTPError on 422 response."""
        sage = SageRPC()
        mock_resp = mock_response({"error": "invalid"}, status_code=422)
        with patch.object(sage.session, "post", return_value=mock_resp):
            with pytest.raises(requests.HTTPError):
                sage.submit_transaction({})


class TestSageAddressIntegration:
    def test_generate_address_from_sage(self):
        """Given mnemonic from get_secret_key, derive and encode silent payment address."""
        # Key derivation runs through the SDK adapter; encode/decode are shared.py glue.
        import sdk_adapter
        from shared import (
            encode_silent_payment_address,
            decode_silent_payment_address,
        )

        # Simulate Sage returning a mnemonic
        mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

        # Derive keys as the integration would (via the SDK adapter)
        keys = sdk_adapter.keys_from_mnemonic(mnemonic)
        scan_pk = bytes(keys.scan_pk().to_bytes())
        spend_pk = bytes(keys.spend_pk().to_bytes())

        # Encode address
        addr = encode_silent_payment_address(scan_pk, spend_pk)

        # Verify prefix
        assert addr.startswith("tspxch1")

        # Verify round-trip
        decoded_scan, decoded_spend = decode_silent_payment_address(addr)
        assert decoded_scan == scan_pk
        assert decoded_spend == spend_pk


class TestSendPaymentSpendBundle:
    """Verify the spend bundle flow uses the same coin for input_hash and spending."""

    @pytest.mark.skip(
        reason="crypto derivation + spend-bundle construction now run through the "
        "SDK send/spend path; the same-coin-for-input_hash invariant is exercised "
        "there, with no standalone analogue here"
    )
    def test_spend_bundle_coin_matches_input_hash_coin(self):
        """The coin_id used for input_hash derivation equals the coin spent in the bundle.

        The silent-payment send (ECDH shared secret, output tweak, one-time pk,
        CoinSpend + augmented AGG_SIG_ME signing) is handled by the SDK send/spend
        path, which enforces the same-coin-for-input_hash invariant.
        """

    def test_spend_bundle_has_change_output(self):
        """When payment amount < coin value, change condition is included."""
        # The sender's standard p2 puzzle hash is derived through the SDK adapter
        # (the standard puzzle-hash-for-pk of the wallet-index pk, which synthesizes
        # internally).
        import sdk_adapter
        from chia_rs import Program

        sender_mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
        sender_puzzle_hash = sdk_adapter.wallet_puzzle_hash(sender_mnemonic, 0)

        # Build conditions with change
        coin_value = 1000000
        payment = 400000
        fee = 100
        change = coin_value - payment - fee

        onetime_ph = bytes(32)  # placeholder
        conditions = [
            [51, onetime_ph, payment],
        ]
        if change > 0:
            conditions.append([51, sender_puzzle_hash, change])
        if fee > 0:
            conditions.append([52, fee])

        delegated_puzzle = Program.to((1, conditions))
        # Verify the conditions are structured correctly
        assert change == 599900
        # Delegated puzzle should serialize without error
        assert len(bytes(delegated_puzzle)) > 0


# --------------------------------------------------------------------------
# Server authentication: the pinned wallet certificate (real TLS on loopback)
# --------------------------------------------------------------------------

import http.server
import json as _json
import shutil
import ssl
import subprocess
import threading
import warnings

import sage_rpc


def _make_cert(directory, name):
    """A throwaway self-signed certificate + key (like Sage's: for chia.net, not
    for 127.0.0.1) -> (cert path, key path)."""
    cert, key = directory / f"{name}.crt", directory / f"{name}.key"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
         "-subj", "/CN=Chia", "-addext", "subjectAltName=DNS:chia.net",
         "-keyout", str(key), "-out", str(cert)],
        check=True, capture_output=True,
    )
    return str(cert), str(key)


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        body = _json.dumps({"endpoint": self.path}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


@pytest.fixture
def tls_server():
    """Start loopback HTTPS servers; each requires a client certificate equal to
    its own (as Sage does). Yields ``start(cert, key) -> url``."""
    servers = []

    def start(cert, key):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(cert)
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"https://127.0.0.1:{server.server_address[1]}"

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


needs_openssl = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl CLI not installed")


@needs_openssl
class TestSageServerPinning:
    def test_server_presenting_the_wallet_certificate_is_accepted_without_warnings(self, tmp_path, tls_server):
        """The server presents the same certificate the client holds: the call
        succeeds, and urllib3 raises no InsecureRequestWarning (a pinned
        connection counts as verified), so no warning filter is needed."""
        cert, key = _make_cert(tmp_path, "wallet")
        sage = SageRPC(url=tls_server(cert, key), cert_path=cert, key_path=key)
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            assert sage.get_keys() == {"endpoint": "/get_keys"}
            assert sage.get_sync_status() == {"endpoint": "/get_sync_status"}

    def test_server_presenting_another_certificate_is_refused(self, tmp_path, tls_server):
        """A server on the Sage port with a different certificate (anything but
        the Sage instance that owns wallet.key) is refused during the handshake:
        no request, and so no fingerprint login or spend bundle, reaches it."""
        cert, key = _make_cert(tmp_path, "wallet")
        other_cert, other_key = _make_cert(tmp_path, "other")
        sage = SageRPC(url=tls_server(other_cert, other_key), cert_path=cert, key_path=key)
        with pytest.raises(requests.exceptions.SSLError, match="[Ff]ingerprint"):
            sage.get_keys()

    def test_missing_certificate_is_an_error_not_an_unpinned_connection(self, tmp_path, tls_server):
        cert, key = _make_cert(tmp_path, "wallet")
        sage = SageRPC(url=tls_server(cert, key), cert_path=str(tmp_path / "absent.crt"), key_path=key)
        with pytest.raises(OSError):
            sage.get_keys()

    def test_certificate_fingerprint_reads_the_first_pem_certificate(self, tmp_path):
        cert, _key = _make_cert(tmp_path, "wallet")
        der = ssl.PEM_cert_to_DER_cert(open(cert).read())
        import hashlib
        assert sage_rpc.certificate_fingerprint(cert) == hashlib.sha256(der).hexdigest()
        empty = tmp_path / "empty.crt"
        empty.write_text("not a certificate\n")
        with pytest.raises(ValueError):
            sage_rpc.certificate_fingerprint(str(empty))


def test_sage_rpc_installs_no_global_warning_filter():
    """sage_rpc.py does not silence urllib3 warnings for the whole process, and
    certificate verification is switched off in exactly one place."""
    import inspect
    source = inspect.getsource(sage_rpc)
    assert "disable_warnings" not in source
    assert source.count("self.session.verify = False") == 1
    assert "assert_fingerprint" in source
