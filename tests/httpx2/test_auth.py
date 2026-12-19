"""
Unit tests for auth classes.

Integration tests also exist in tests/client/test_auth.py
"""

import hashlib
from collections.abc import Iterator
from typing import Any
from urllib.request import parse_keqv_list

import pytest

import httpx2


def test_basic_auth() -> None:
    auth = httpx2.BasicAuth(username="user", password="pass")
    request = httpx2.Request("GET", "https://www.example.com")

    # The initial request should include a basic auth header.
    flow = auth.sync_auth_flow(request)
    request = next(flow)
    assert request.headers["Authorization"].startswith("Basic")

    # No other requests are made.
    response = httpx2.Response(content=b"Hello, world!", status_code=200)
    with pytest.raises(StopIteration):
        flow.send(response)


def test_digest_auth_with_200() -> None:
    auth = httpx2.DigestAuth(username="user", password="pass")
    request = httpx2.Request("GET", "https://www.example.com")

    # The initial request should not include an auth header.
    flow = auth.sync_auth_flow(request)
    request = next(flow)
    assert "Authorization" not in request.headers

    # If a 200 response is returned, then no other requests are made.
    response = httpx2.Response(content=b"Hello, world!", status_code=200)
    with pytest.raises(StopIteration):
        flow.send(response)


def test_digest_auth_with_401() -> None:
    auth = httpx2.DigestAuth(username="user", password="pass")
    request = httpx2.Request("GET", "https://www.example.com")

    # The initial request should not include an auth header.
    flow = auth.sync_auth_flow(request)
    request = next(flow)
    assert "Authorization" not in request.headers

    # If a 401 response is returned, then a digest auth request is made.
    headers = {"WWW-Authenticate": 'Digest realm="...", qop="auth", nonce="...", opaque="..."'}
    response = httpx2.Response(content=b"Auth required", status_code=401, headers=headers, request=request)
    request = flow.send(response)
    assert request.headers["Authorization"].startswith("Digest")

    # No other requests are made.
    response = httpx2.Response(content=b"Hello, world!", status_code=200)
    with pytest.raises(StopIteration):
        flow.send(response)


def test_digest_auth_challenge_parameters_are_case_and_whitespace_insensitive() -> None:
    auth = httpx2.DigestAuth(username="user", password="pass")
    request = httpx2.Request("GET", "https://www.example.com")
    flow = auth.sync_auth_flow(request)
    request = next(flow)

    headers = {"WWW-Authenticate": 'Digest Realm = "r", NONCE="n", QOP="auth", Algorithm=SHA-256, Opaque="o"'}
    response = httpx2.Response(content=b"Auth required", status_code=401, headers=headers, request=request)
    authorization = flow.send(response).headers["Authorization"]

    assert 'realm="r"' in authorization
    assert 'nonce="n"' in authorization
    assert "qop=auth" in authorization
    assert "algorithm=SHA-256" in authorization
    assert 'opaque="o"' in authorization


def test_digest_auth_with_401_nonce_counting() -> None:
    auth = httpx2.DigestAuth(username="user", password="pass")
    request = httpx2.Request("GET", "https://www.example.com")

    # The initial request should not include an auth header.
    flow = auth.sync_auth_flow(request)
    request = next(flow)
    assert "Authorization" not in request.headers

    # If a 401 response is returned, then a digest auth request is made.
    headers = {"WWW-Authenticate": 'Digest realm="...", qop="auth", nonce="...", opaque="..."'}
    response = httpx2.Response(content=b"Auth required", status_code=401, headers=headers, request=request)
    first_request = flow.send(response)
    assert first_request.headers["Authorization"].startswith("Digest")

    # Each subsequent request contains the digest header by default...
    request = httpx2.Request("GET", "https://www.example.com")
    flow = auth.sync_auth_flow(request)
    second_request = next(flow)
    assert second_request.headers["Authorization"].startswith("Digest")

    # ... and the client nonce count (nc) is increased
    first_nc = parse_keqv_list(first_request.headers["Authorization"].split(", "))["nc"]
    second_nc = parse_keqv_list(second_request.headers["Authorization"].split(", "))["nc"]
    assert int(first_nc, 16) + 1 == int(second_nc, 16)

    # No other requests are made.
    response = httpx2.Response(content=b"Hello, world!", status_code=200)
    with pytest.raises(StopIteration):
        flow.send(response)


def set_cookies(request: httpx2.Request) -> httpx2.Response:
    headers = {
        "Set-Cookie": "session=.session_value...",
        "WWW-Authenticate": 'Digest realm="...", qop="auth", nonce="...", opaque="..."',
    }
    if request.url.path == "/auth":
        return httpx2.Response(content=b"Auth required", status_code=401, headers=headers)
    else:
        raise NotImplementedError()  # pragma: no cover


def test_digest_auth_setting_cookie_in_request() -> None:
    url = "https://www.example.com/auth"
    client = httpx2.Client(transport=httpx2.MockTransport(set_cookies))
    request = client.build_request("GET", url)

    auth = httpx2.DigestAuth(username="user", password="pass")
    flow = auth.sync_auth_flow(request)
    request = next(flow)
    assert "Authorization" not in request.headers

    response = client.get(url)
    assert len(response.cookies) > 0
    assert response.cookies["session"] == ".session_value..."

    request = flow.send(response)
    assert request.headers["Authorization"].startswith("Digest")
    assert request.headers["Cookie"] == "session=.session_value..."

    # No other requests are made.
    response = httpx2.Response(content=b"Hello, world!", status_code=200, request=request)
    with pytest.raises(StopIteration):
        flow.send(response)


def test_digest_auth_rfc_2069() -> None:
    # Example from https://datatracker.ietf.org/doc/html/rfc2069#section-2.4
    # with corrected response from https://www.rfc-editor.org/errata/eid749

    auth = httpx2.DigestAuth(username="Mufasa", password="CircleOfLife")
    request = httpx2.Request("GET", "https://www.example.com/dir/index.html")

    # The initial request should not include an auth header.
    flow = auth.sync_auth_flow(request)
    request = next(flow)
    assert "Authorization" not in request.headers

    # If a 401 response is returned, then a digest auth request is made.
    headers = {
        "WWW-Authenticate": (
            'Digest realm="testrealm@host.com", '
            'nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", '
            'opaque="5ccc069c403ebaf9f0171e9517f40e41"'
        )
    }
    response = httpx2.Response(content=b"Auth required", status_code=401, headers=headers, request=request)
    request = flow.send(response)
    assert request.headers["Authorization"].startswith("Digest")
    assert 'username="Mufasa"' in request.headers["Authorization"]
    assert 'realm="testrealm@host.com"' in request.headers["Authorization"]
    assert 'nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093"' in request.headers["Authorization"]
    assert 'uri="/dir/index.html"' in request.headers["Authorization"]
    assert 'opaque="5ccc069c403ebaf9f0171e9517f40e41"' in request.headers["Authorization"]
    assert 'response="1949323746fe6a43ef61f9606e7febea"' in request.headers["Authorization"]

    # No other requests are made.
    response = httpx2.Response(content=b"Hello, world!", status_code=200)
    with pytest.raises(StopIteration):
        flow.send(response)


def test_digest_auth_rfc_7616_md5(monkeypatch: pytest.MonkeyPatch) -> None:
    # Example from https://datatracker.ietf.org/doc/html/rfc7616#section-3.9.1

    def mock_get_client_nonce(nonce_count: int, nonce: bytes) -> bytes:
        return b"f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ"

    auth = httpx2.DigestAuth(username="Mufasa", password="Circle of Life")
    monkeypatch.setattr(auth, "_get_client_nonce", mock_get_client_nonce)

    request = httpx2.Request("GET", "https://www.example.com/dir/index.html")

    # The initial request should not include an auth header.
    flow = auth.sync_auth_flow(request)
    request = next(flow)
    assert "Authorization" not in request.headers

    # If a 401 response is returned, then a digest auth request is made.
    headers = {
        "WWW-Authenticate": (
            'Digest realm="http-auth@example.org", '
            'qop="auth, auth-int", '
            "algorithm=MD5, "
            'nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", '
            'opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS"'
        )
    }
    response = httpx2.Response(content=b"Auth required", status_code=401, headers=headers, request=request)
    request = flow.send(response)
    assert request.headers["Authorization"].startswith("Digest")
    assert 'username="Mufasa"' in request.headers["Authorization"]
    assert 'realm="http-auth@example.org"' in request.headers["Authorization"]
    assert 'uri="/dir/index.html"' in request.headers["Authorization"]
    assert "algorithm=MD5" in request.headers["Authorization"]
    assert 'nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v"' in request.headers["Authorization"]
    assert "nc=00000001" in request.headers["Authorization"]
    assert 'cnonce="f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ"' in request.headers["Authorization"]
    assert "qop=auth" in request.headers["Authorization"]
    assert 'opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS"' in request.headers["Authorization"]
    assert 'response="8ca523f5e9506fed4657c9700eebdbec"' in request.headers["Authorization"]

    # No other requests are made.
    response = httpx2.Response(content=b"Hello, world!", status_code=200)
    with pytest.raises(StopIteration):
        flow.send(response)


@pytest.mark.parametrize(
    "algorithm, method, content, expected_response",
    [
        ("MD5", "POST", b"Hello, world!", "ce37b7b71dad881db8b7f8015d2446f5"),
        ("MD5", "GET", b"", "8804a53d3640a40a4f73cea12c5ba451"),
        (
            "SHA-256",
            "POST",
            b"Hello, world!",
            "c061051d755c6bf3b7271a6c90b58bed403a7315a7ba44ec43bff073bf7dc394",
        ),
        (
            "SHA-256",
            "GET",
            b"",
            "8bdf6f15638e260831e905028de5450562816d093c9bfc5c13d3a46adcdde940",
        ),
        (
            "SHA-512",
            "POST",
            b"Hello, world!",
            "d0f6733ae3f2a6363cb0e1aa049a436520ffccd39ec8a56b531fe028f69cebe2dfb41a45fcac84fca57b84d0badc2fcbe13517ecb77e2fbffb13196c4854d7aa",
        ),
        ("MD5-SESS", "POST", b"Hello, world!", "cbb6f810f02ef8984650aefdbf5c02aa"),
    ],
)
def test_digest_auth_qop_auth_int(
    monkeypatch: pytest.MonkeyPatch, algorithm: str, method: str, content: bytes, expected_response: str
) -> None:
    # https://datatracker.ietf.org/doc/html/rfc7616#section-3.4.3

    def mock_get_client_nonce(nonce_count: int, nonce: bytes) -> bytes:
        return b"f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ"

    auth = httpx2.DigestAuth(username="Mufasa", password="Circle of Life")
    monkeypatch.setattr(auth, "_get_client_nonce", mock_get_client_nonce)

    request = httpx2.Request(method, "https://www.example.com/dir/index.html", content=content)

    flow = auth.sync_auth_flow(request)
    request = next(flow)
    assert "Authorization" not in request.headers

    headers = {
        "WWW-Authenticate": (
            'Digest realm="http-auth@example.org", '
            'qop="auth-int", '
            f"algorithm={algorithm}, "
            'nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", '
            'opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS"'
        )
    }
    response = httpx2.Response(content=b"Auth required", status_code=401, headers=headers, request=request)
    request = flow.send(response)
    authorization = request.headers["Authorization"]
    assert authorization.startswith("Digest")
    assert "qop=auth-int" in authorization
    assert "nc=00000001" in authorization
    assert f'response="{expected_response}"' in authorization

    # No other requests are made.
    response = httpx2.Response(content=b"Hello, world!", status_code=200)
    with pytest.raises(StopIteration):
        flow.send(response)


AUTH_INT_CHALLENGE = {
    "WWW-Authenticate": (
        'Digest realm="http-auth@example.org", qop="auth-int", nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v"'
    )
}


def expected_auth_int_response(method: str, uri: str, body: bytes, cnonce: str) -> str:
    def md5(data: str | bytes) -> str:
        return hashlib.md5(data.encode() if isinstance(data, str) else data).hexdigest()

    ha1 = md5("Mufasa:http-auth@example.org:Circle of Life")
    ha2 = md5(f"{method}:{uri}:{md5(body)}")
    return md5(f"{ha1}:7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v:00000001:{cnonce}:auth-int:{ha2}")


@pytest.mark.parametrize("kind", ["stream", "multipart"])
def test_digest_auth_qop_auth_int_reads_request_body(monkeypatch: pytest.MonkeyPatch, kind: str) -> None:
    def content() -> Iterator[bytes]:
        yield b"Hello, "
        yield b"world!"

    def mock_get_client_nonce(nonce_count: int, nonce: bytes) -> bytes:
        return b"f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ"

    auth = httpx2.DigestAuth(username="Mufasa", password="Circle of Life")
    monkeypatch.setattr(auth, "_get_client_nonce", mock_get_client_nonce)
    if kind == "stream":
        request = httpx2.Request("POST", "https://www.example.com/", content=content())
    else:
        request = httpx2.Request("POST", "https://www.example.com/", files={"file": ("a.txt", b"Hello, world!")})

    flow = auth.sync_auth_flow(request)
    request = next(flow)

    response = httpx2.Response(status_code=401, headers=AUTH_INT_CHALLENGE, request=request)
    request = flow.send(response)

    body = b"".join(request.stream)  # type: ignore[arg-type]
    if kind == "stream":
        assert body == b"Hello, world!"
    expected = expected_auth_int_response("POST", "/", body, "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ")
    assert f'response="{expected}"' in request.headers["Authorization"]


def test_digest_auth_qop_auth_int_unread_request_body_keeps_nonce_count() -> None:
    def content() -> Iterator[bytes]:
        yield b"Hello, world!"  # pragma: no cover

    auth = httpx2.DigestAuth(username="Mufasa", password="Circle of Life")
    request = httpx2.Request("POST", "https://www.example.com/", content=content())

    # `auth_flow` on its own does not read the body.
    flow = auth.auth_flow(request)
    request = next(flow)
    response = httpx2.Response(status_code=401, headers=AUTH_INT_CHALLENGE, request=request)
    with pytest.raises(httpx2.RequestNotRead):
        flow.send(response)

    request = httpx2.Request("POST", "https://www.example.com/", content=b"Hello, world!")
    request = next(auth.sync_auth_flow(request))
    assert "nc=00000001" in request.headers["Authorization"]


def test_digest_auth_qop_prefers_auth_over_auth_int() -> None:
    auth = httpx2.DigestAuth(username="Mufasa", password="Circle of Life")
    request = httpx2.Request("POST", "https://www.example.com/", content=b"Hello, world!")

    flow = auth.sync_auth_flow(request)
    request = next(flow)

    headers = {
        "WWW-Authenticate": (
            'Digest realm="http-auth@example.org", '
            'qop="auth-int, auth", '
            'nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v"'
        )
    }
    response = httpx2.Response(status_code=401, headers=headers, request=request)
    request = flow.send(response)
    assert "qop=auth," in request.headers["Authorization"]


def test_digest_auth_rfc_7616_sha_256(monkeypatch: pytest.MonkeyPatch) -> None:
    # Example from https://datatracker.ietf.org/doc/html/rfc7616#section-3.9.1

    def mock_get_client_nonce(nonce_count: int, nonce: bytes) -> bytes:
        return b"f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ"

    auth = httpx2.DigestAuth(username="Mufasa", password="Circle of Life")
    monkeypatch.setattr(auth, "_get_client_nonce", mock_get_client_nonce)

    request = httpx2.Request("GET", "https://www.example.com/dir/index.html")

    # The initial request should not include an auth header.
    flow = auth.sync_auth_flow(request)
    request = next(flow)
    assert "Authorization" not in request.headers

    # If a 401 response is returned, then a digest auth request is made.
    headers = {
        "WWW-Authenticate": (
            'Digest realm="http-auth@example.org", '
            'qop="auth, auth-int", '
            "algorithm=SHA-256, "
            'nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", '
            'opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS"'
        )
    }
    response = httpx2.Response(content=b"Auth required", status_code=401, headers=headers, request=request)
    request = flow.send(response)
    assert request.headers["Authorization"].startswith("Digest")
    assert 'username="Mufasa"' in request.headers["Authorization"]
    assert 'realm="http-auth@example.org"' in request.headers["Authorization"]
    assert 'uri="/dir/index.html"' in request.headers["Authorization"]
    assert "algorithm=SHA-256" in request.headers["Authorization"]
    assert 'nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v"' in request.headers["Authorization"]
    assert "nc=00000001" in request.headers["Authorization"]
    assert 'cnonce="f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ"' in request.headers["Authorization"]
    assert "qop=auth" in request.headers["Authorization"]
    assert 'opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS"' in request.headers["Authorization"]
    assert (
        'response="753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1"'
        in request.headers["Authorization"]
    )

    # No other requests are made.
    response = httpx2.Response(content=b"Hello, world!", status_code=200)
    with pytest.raises(StopIteration):
        flow.send(response)


def test_digest_auth_empty_realm() -> None:
    auth = httpx2.DigestAuth(username="user", password="pass")
    request = httpx2.Request("GET", "https://www.example.com")

    flow = auth.sync_auth_flow(request)
    request = next(flow)

    # Digest realm has been left empty.
    headers = {"WWW-Authenticate": 'Digest realm=, qop="auth", nonce="...", opaque="..."'}
    response = httpx2.Response(content=b"Auth required", status_code=401, headers=headers, request=request)
    request = flow.send(response)

    assert request.headers["Authorization"].startswith('Digest username="user", realm="", nonce="..."')


def test_digest_auth_unsupported_algorithm() -> None:
    auth = httpx2.DigestAuth(username="user", password="pass")
    flow = auth.sync_auth_flow(httpx2.Request("GET", "https://www.example.com"))
    request = next(flow)

    headers = {"WWW-Authenticate": 'Digest realm="test", algorithm=UNKNOWN, nonce="abc"'}
    response = httpx2.Response(status_code=401, headers=headers, request=request)
    with pytest.raises(httpx2.ProtocolError, match="Unsupported digest auth algorithm 'UNKNOWN'"):
        flow.send(response)


def fips_blocked_md5(data: bytes = b"") -> Any:
    raise ValueError("[digital envelope routines] unsupported")


@pytest.mark.parametrize(
    ["md5", "error", "match"],
    [
        pytest.param(fips_blocked_md5, ValueError, "digital envelope routines", id="blocked"),
        pytest.param(None, httpx2.ProtocolError, "Unsupported digest auth algorithm 'MD5'", id="removed"),
    ],
)
def test_digest_auth_md5_unavailable(
    monkeypatch: pytest.MonkeyPatch, md5: Any, error: type[Exception], match: str
) -> None:
    if md5 is None:
        monkeypatch.delattr(hashlib, "md5", raising=False)
    else:
        monkeypatch.setattr(hashlib, "md5", md5)
    auth = httpx2.DigestAuth(username="user", password="pass")
    flow = auth.sync_auth_flow(httpx2.Request("GET", "https://www.example.com"))
    request = next(flow)

    headers = {"WWW-Authenticate": 'Digest realm="test", algorithm=MD5, nonce="abc"'}
    response = httpx2.Response(status_code=401, headers=headers, request=request)
    with pytest.raises(error, match=match):
        flow.send(response)
