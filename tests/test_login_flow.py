"""End-to-end SRP login against a fake Apple server that verifies the proof."""
# pylint: disable=protected-access
import base64
import hashlib
import json
from unittest.mock import patch

import pytest
import requests
import srp

from pyicloud.base import PyiCloudService
from pyicloud.exceptions import PyiCloudFailedLoginException
from pyicloud.session import PyiCloudSession

EMAIL, PASSWORD, SALT, ITERATIONS = "me@example.com", "pw", b"0123456789abcdef", 1000


class _Raw:
    """Secret whose encode() is the stretched password, as srp expects."""

    def __init__(self, protocol):
        digest = hashlib.sha256(PASSWORD.encode()).digest()
        secret = digest if protocol == "s2k" else digest.hex().encode()
        self.key = hashlib.pbkdf2_hmac("sha256", secret, SALT, ITERATIONS, 32)

    def encode(self):
        return self.key


class FakeApple:
    """Rejects signin/init with 503 unless the sign-in page was opened."""

    def __init__(self, protocol="s2k", page_status=200):
        self.protocol, self.page_status = protocol, page_status
        self.calls, self.verifier = [], None

    def request(self, method, url, **kw):
        step = url.split("/auth/")[-1].split("/ws/1/")[-1]
        self.calls.append(step)
        headers, data = kw.get("headers") or {}, kw.get("json") or {}
        if step == "authorize/signin":
            return self.reply(
                self.page_status,
                scnt="s1",
                **{"X-Apple-ID-Session-Id": "id1", "X-Apple-Auth-Attributes": "a1"},
            )
        if step == "signin/init":
            if headers.get("X-Apple-Auth-Attributes") != "a1":
                return self.reply(503)
            assert headers["scnt"] == "s1"
            assert headers["X-Apple-ID-Session-Id"] == "id1"
            assert headers["X-Apple-FD-Client-Info"]
            # Build the verifier with our fixed salt instead of a random one.
            # pylint: disable=import-outside-toplevel
            from srp import _pysrp as py
            N, g = py.get_ng(srp.NG_2048, None, None)
            x = py.gen_x(hashlib.sha256, SALT, EMAIL, _Raw(self.protocol))
            vkey = py.long_to_bytes(pow(g, x, N))
            self.verifier = py.Verifier(
                EMAIL, SALT, vkey, base64.b64decode(data["a"]),
                hash_alg=srp.SHA256, ng_type=srp.NG_2048,
            )
            _, b = self.verifier.get_challenge()
            return self.reply(200, {
                "salt": base64.b64encode(SALT).decode(), "c": "c", "iteration": ITERATIONS,
                "b": base64.b64encode(b).decode(), "protocol": self.protocol,
            }, scnt="s2")
        if step == "signin/complete":
            assert headers["scnt"] == "s2"
            ok = self.verifier.verify_session(base64.b64decode(data["m1"]))
            return self.reply(200 if ok else 401, {}, **{"X-Apple-Session-Token": "t"})
        if step == "accountLogin":
            return self.reply(200, {"dsInfo": {"hsaVersion": 2}, "hsaTrustedBrowser": True})
        raise AssertionError(url)

    @staticmethod
    def reply(status, body=None, **headers):
        res = requests.Response()
        res.status_code, res.reason = status, "reason"
        res._content = b"<html>" if body is None else json.dumps(body).encode()
        res.headers.update(headers)
        res.headers["Content-Type"] = "text/html" if body is None else "application/json"
        return res


def login(apple):
    """Log in against the fake server with a fresh session."""
    srp.no_username_in_x()
    with (
        patch("requests.Session.request", side_effect=apple.request),
        patch.object(PyiCloudSession, "_load_session_data"),
        patch.object(PyiCloudSession, "_save_session_data"),
    ):
        return PyiCloudService(EMAIL, PASSWORD, cookie_directory=".")


@pytest.mark.parametrize("protocol", ["s2k", "s2k_fo"])
def test_full_login(protocol):
    """Both password protocols produce a proof the server accepts."""
    apple = FakeApple(protocol)
    login(apple)
    assert apple.calls == [
        "authorize/signin", "signin/init", "signin/complete", "accountLogin"
    ]


def test_signin_page_failure_is_a_failed_login():
    """An error opening the sign-in page is reported like any login failure."""
    with pytest.raises(PyiCloudFailedLoginException):
        login(FakeApple(page_status=503))
