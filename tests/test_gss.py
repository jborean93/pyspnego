# -*- coding: utf-8 -*-
# Copyright: (c) 2020, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

import collections
import gc
import re
import typing

import pytest
from pytest_mock import MockerFixture

import spnego
import spnego._gss
import spnego.iov
from spnego.exceptions import InvalidCredentialError, NoContextError

from .conftest import KerberosRealm


@pytest.fixture()
def gss_client(kerb_realm: KerberosRealm) -> spnego._gss.GSSAPIProxy:
    """A GSSAPI Kerberos client context for the user of the realm."""
    pytest.importorskip("gssapi")
    return spnego._gss.GSSAPIProxy(kerb_realm.username, protocol="kerberos")


def test_gss_sasl_description_fail(mocker, monkeypatch):
    gssapi = pytest.importorskip("gssapi")
    SASLResult = collections.namedtuple("SASLResult", ["mech_description"])

    mock_inquire_sasl = mocker.MagicMock()
    mock_inquire_sasl.side_effect = [Exception, SASLResult(b"result")]
    monkeypatch.setattr(gssapi.raw, "inquire_saslname_for_mech", mock_inquire_sasl)

    actual = spnego._gss._gss_sasl_description(gssapi.OID.from_int_seq("1.2.3"))
    assert actual is None

    actual = spnego._gss._gss_sasl_description(gssapi.OID.from_int_seq("1.2.3"))
    assert actual is None

    actual = spnego._gss._gss_sasl_description(gssapi.OID.from_int_seq("1.2.3.4"))
    assert actual == b"result"

    actual = spnego._gss._gss_sasl_description(gssapi.OID.from_int_seq("1.2.3.4"))
    assert actual == b"result"

    assert mock_inquire_sasl.call_count == 2


def test_build_iov_list(gss_client: spnego._gss.GSSAPIProxy) -> None:
    actual = gss_client._build_iov_list(
        [
            (spnego.iov.BufferType.header, b"\x01"),
            (spnego.iov.BufferType.data, 1),
            (spnego.iov.BufferType.padding, True),
            spnego.iov.BufferType.header,
            spnego.iov.BufferType.stream,
            b"\x02",
        ],
        gss_client._convert_iov_buffer,
    )

    assert len(actual) == 6
    assert actual[0] == (spnego.iov.BufferType.header, False, b"\x01")
    assert actual[1] == (spnego.iov.BufferType.data, False, b"\x00")
    assert actual[2] == (spnego.iov.BufferType.padding, True, None)
    assert actual[3] == (spnego.iov.BufferType.header, True, None)
    assert actual[4] == (spnego.iov.BufferType.stream, False, None)
    assert actual[5] == (spnego.iov.BufferType.data, False, b"\x02")


def test_gssapi_query_message_sizes_fail(gss_client: spnego._gss.GSSAPIProxy) -> None:

    with pytest.raises(NoContextError, match="Cannot get message sizes until context has been established"):
        gss_client.query_message_sizes()


def test_gssapi_wrap_no_context(gss_client: spnego._gss.GSSAPIProxy) -> None:

    with pytest.raises(NoContextError, match="Cannot wrap until context has been established"):
        gss_client.wrap(b"data")


def test_gssapi_wrap_iov_no_context(gss_client: spnego._gss.GSSAPIProxy) -> None:

    with pytest.raises(NoContextError, match="Cannot wrap until context has been established"):
        gss_client.wrap_iov([])


def test_gssapi_wrap_winrm_no_context(gss_client: spnego._gss.GSSAPIProxy) -> None:

    with pytest.raises(NoContextError, match="Cannot wrap until context has been established"):
        gss_client.wrap_winrm(b"data")


def test_gssapi_unwrap_no_context(gss_client: spnego._gss.GSSAPIProxy) -> None:

    with pytest.raises(NoContextError, match="Cannot unwrap until context has been established"):
        gss_client.unwrap(b"data")


def test_gssapi_unwrap_iov_no_context(gss_client: spnego._gss.GSSAPIProxy) -> None:

    with pytest.raises(NoContextError, match="Cannot unwrap until context has been established"):
        gss_client.unwrap_iov([])


def test_gssapi_unwrap_winrm_no_context(gss_client: spnego._gss.GSSAPIProxy) -> None:

    with pytest.raises(NoContextError, match="Cannot unwrap until context has been established"):
        gss_client.unwrap_winrm(b"header", b"data")


def test_gssapi_sign_no_context(gss_client: spnego._gss.GSSAPIProxy) -> None:

    with pytest.raises(NoContextError, match="Cannot sign until context has been established"):
        gss_client.sign(b"data")


def test_gssapi_verify_no_context(gss_client: spnego._gss.GSSAPIProxy) -> None:

    with pytest.raises(NoContextError, match="Cannot verify until context has been established"):
        gss_client.verify(b"data", b"mic")


def test_build_iov_list_invalid_tuple(gss_client: spnego._gss.GSSAPIProxy) -> None:

    expected = "IOV entry tuple must contain 2 values, the type and data, see IOVBuffer."
    with pytest.raises(ValueError, match=expected):
        gss_client._build_iov_list([(1, 2, 3)], gss_client._convert_iov_buffer)  # type: ignore[list-item] # we are testing this


def test_build_iov_list_invalid_buffer_type(gss_client: spnego._gss.GSSAPIProxy) -> None:

    expected = "IOV entry[0] must specify the BufferType as an int"
    with pytest.raises(ValueError, match=re.escape(expected)):
        gss_client._build_iov_list([(b"", b"")], gss_client._convert_iov_buffer)  # type: ignore[list-item] # we are testing this


def test_build_iov_list_invalid_data(gss_client: spnego._gss.GSSAPIProxy) -> None:

    expected = "IOV entry[1] must specify the buffer bytes, length of the buffer, or whether it is auto allocated."
    with pytest.raises(ValueError, match=re.escape(expected)):
        gss_client._build_iov_list([(1, "data")], gss_client._convert_iov_buffer)  # type: ignore[list-item] # we are testing this


def test_build_iov_list_invalid_value(gss_client: spnego._gss.GSSAPIProxy) -> None:

    expected = "IOV entry must be a IOVBuffer tuple, int, or bytes"
    with pytest.raises(ValueError, match=re.escape(expected)):
        gss_client._build_iov_list([None], gss_client._convert_iov_buffer)  # type: ignore[list-item] # we are testing this


def test_no_gssapi_library(monkeypatch):
    monkeypatch.setattr(spnego._gss, "HAS_GSSAPI", False)

    with pytest.raises(ImportError, match="GSSAPIProxy requires the Python gssapi library"):
        spnego._gss.GSSAPIProxy()


@pytest.mark.skipif(not spnego._gss.HAS_GSSAPI, reason="Requires the gssapi library to be installed for testing")
def test_gssapi_no_valid_acceptor_cred():
    server_creds: typing.List[typing.Tuple[spnego.Credential, str]] = [
        (spnego.KerberosCCache("ccache"), "kerberos"),
        (spnego.KerberosKeytab("user_princ", "ccache"), "kerberos"),
        (spnego.NTLMHash("user_princ"), "ntlm"),
    ]
    for cred, protocol in server_creds:
        if protocol not in spnego._gss.GSSAPIProxy.available_protocols():
            continue

        with pytest.raises(InvalidCredentialError, match="No applicable credentials available"):
            spnego._gss.GSSAPIProxy(cred, protocol=protocol, usage="accept")


@pytest.mark.parametrize(
    "value, expected",
    [
        ("", b""),
        ("foo", b"foo"),
        ("café", b"caf\xc3\xa9"),
        (
            b"\xdd\xba\xe2\xd9\x12\x53".decode("utf-16-le", errors="surrogatepass"),
            b"\xeb\xab\x9d\xef\xbf\xbd\xe5\x8c\x92",
        ),
        (
            b"\xdd\xba\xe2\xd9\x12\x53".decode("utf-16-le", errors="replace"),
            b"\xeb\xab\x9d\xef\xbf\xbd\xe5\x8c\x92",
        ),
    ],
)
def test_encode_password(
    value: str,
    expected: bytes,
) -> None:
    actual = spnego._gss._encode_kerb_password(value)
    assert actual == expected


def _track_kinit_ccaches(mocker: MockerFixture) -> typing.List[typing.Tuple[typing.Any, typing.Any]]:
    """Records the context and MEMORY ccache objects _kinit creates.

    The ccache objects are checked directly rather than resolving them by name. Resolving the name of a destroyed
    MEMORY ccache creates a new empty cache with that name and Heimdal reuses the names of destroyed caches as they are
    based on the address of the cache structure.
    """
    krb5 = spnego._gss.krb5
    real_cc_new_unique = krb5.cc_new_unique
    ccaches: typing.List[typing.Tuple[typing.Any, typing.Any]] = []

    def cc_new_unique(ctx: typing.Any, cache_type: bytes) -> typing.Any:
        ccache = real_cc_new_unique(ctx, cache_type)
        ccaches.append((ctx, ccache))
        return ccache

    mocker.patch.object(krb5, "cc_new_unique", side_effect=cc_new_unique)
    return ccaches


def _ccache_alive(ctx: typing.Any, ccache: typing.Any) -> bool:
    # pykrb5 clears the handle once cc_destroy has been called on it.
    if ccache.addr is None:
        return False

    spnego._gss.krb5.cc_get_principal(ctx, ccache)
    return True


@pytest.mark.parametrize("use_keytab", [False, True])
def test_gssapi_kinit_ccache_destroyed(use_keytab: bool, kerb_realm: KerberosRealm, mocker: MockerFixture) -> None:
    if kerb_realm.provider != "gssapi":
        pytest.skip("Test requires the GSSAPI provider")

    ccaches = _track_kinit_ccaches(mocker)

    if use_keytab:
        c = kerb_realm.client(spnego.KerberosKeytab(keytab=kerb_realm.client_keytab, principal=kerb_realm.username))
    else:
        c = kerb_realm.client(kerb_realm.username, kerb_realm.password)

    assert len(ccaches) == 1
    assert _ccache_alive(*ccaches[0])

    # The new context shares the credential so the ccache must stay alive while it is referenced.
    c_new = c.new_context()
    del c
    gc.collect()
    assert _ccache_alive(*ccaches[0])

    s = kerb_realm.server()
    c_new.step(s.step(c_new.step()))
    assert c_new.complete
    assert s.complete

    del c_new
    gc.collect()
    assert not _ccache_alive(*ccaches[0])


def test_gssapi_kinit_ccache_destroyed_on_failure(kerb_realm: KerberosRealm, mocker: MockerFixture) -> None:
    if kerb_realm.provider != "gssapi":
        pytest.skip("Test requires the GSSAPI provider")

    ccaches = _track_kinit_ccaches(mocker)
    mocker.patch.object(spnego._gss, "_gss_acquire_cred_from_ccache", side_effect=RuntimeError("acquire failed"))

    with pytest.raises(RuntimeError, match="acquire failed"):
        kerb_realm.client(kerb_realm.username, kerb_realm.password)

    assert len(ccaches) == 1
    assert not _ccache_alive(*ccaches[0])
