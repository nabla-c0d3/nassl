import base64
import socket
import struct
from pathlib import Path
from typing import Any

import pytest

from nassl.openssl_1_1_1 import _nassl


from nassl.ech_status_enum import OpenSslEchStatusEnum
from nassl.errors import OpenSSLError
from nassl.base_ssl_client import (
    ClientCertificateRequested,
    TlsVersionEnum,
    OpenSslVerifyEnum,
)
from nassl.ephemeral_key_info import (
    OpenSslEvpPkeyEnum,
    OpenSslGroupNameEnum,
    DhEphemeralKeyInfo,
    NistEcDhKeyExchangeInfo,
    EcDhEphemeralKeyInfo,
)
from nassl.openssl_1_0_2.ssl_client import SslClient_OpenSSL_1_0_2
from nassl.openssl_1_1_1.ssl_client import (
    ExtendedMasterSecretSupportEnum,
    OpenSslDigestNidEnum,
    OpenSslEarlyDataStatusEnum,
    SslClient_OpenSSL_1_1_1,
)
from nassl.openssl_4_0_0.ssl_client import SslClient_OpenSSL_4_0_0
from tests.openssl_server import (
    S_Server_OpenSSL_1_1_1,
    ClientAuthConfigEnum,
    S_Server_OpenSSL_1_0_2,
    S_Server_OpenSSL_4_0_0,
)

_SslClientTypes = Any


# TODO(AD): Switch to legacy server and add a TODO; skip tests for TLS 1.3
@pytest.mark.parametrize("ssl_client_cls", [SslClient_OpenSSL_1_0_2, SslClient_OpenSSL_1_1_1, SslClient_OpenSSL_4_0_0])
class TestSslClientClientAuthentication:
    def test_client_authentication_no_certificate_supplied(self, ssl_client_cls: _SslClientTypes) -> None:
        # Given a server that requires client authentication
        with S_Server_OpenSSL_1_0_2(client_auth_config=ClientAuthConfigEnum.REQUIRED) as server:
            # And the client does NOT provide a client certificate
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((server.hostname, server.port))

            ssl_client = ssl_client_cls(
                tls_version=TlsVersionEnum.TLS_1_2,
                underlying_socket=sock,
                ssl_verify=OpenSslVerifyEnum.NONE,
            )
            # When doing the handshake the right error is returned
            with pytest.raises(ClientCertificateRequested):
                ssl_client.do_handshake()

            ssl_client.shutdown()

    def test_client_authentication_no_certificate_supplied_but_ignore(self, ssl_client_cls: _SslClientTypes) -> None:
        # Given a server that accepts optional client authentication
        with S_Server_OpenSSL_1_0_2(client_auth_config=ClientAuthConfigEnum.OPTIONAL) as server:
            # And the client does NOT provide a client cert but is configured to ignore the client auth request
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((server.hostname, server.port))

            ssl_client = ssl_client_cls(
                tls_version=TlsVersionEnum.TLS_1_2,
                underlying_socket=sock,
                ssl_verify=OpenSslVerifyEnum.NONE,
                ignore_client_authentication_requests=True,
            )
            # When doing the handshake, it succeeds
            try:
                ssl_client.do_handshake()
            finally:
                ssl_client.shutdown()

    def test_client_authentication_succeeds(self, ssl_client_cls: _SslClientTypes) -> None:
        # Given a server that requires client authentication
        with S_Server_OpenSSL_1_0_2(client_auth_config=ClientAuthConfigEnum.REQUIRED) as server:
            # And the client provides a client certificate
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((server.hostname, server.port))

            ssl_client = ssl_client_cls(
                tls_version=TlsVersionEnum.TLS_1_2,
                underlying_socket=sock,
                ssl_verify=OpenSslVerifyEnum.NONE,
                client_certificate_chain=server.get_client_certificate_path(),
                client_key=server.get_client_key_path(),
            )

            # When doing the handshake, it succeeds
            try:
                ssl_client.do_handshake()
            finally:
                ssl_client.shutdown()


@pytest.mark.parametrize("ssl_client_cls", [SslClient_OpenSSL_1_0_2, SslClient_OpenSSL_1_1_1, SslClient_OpenSSL_4_0_0])
class TestSslClientOnline:
    def test(self, ssl_client_cls: _SslClientTypes) -> None:
        # Given an SslClient connecting to Google
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        sock.connect(("www.google.com", 443))

        ssl_client = ssl_client_cls(
            tls_version=TlsVersionEnum.TLS_1_2,
            underlying_socket=sock,
            ssl_verify=OpenSslVerifyEnum.NONE,
        )

        # When doing a TLS handshake, it succeeds
        try:
            ssl_client.do_handshake()

            # When sending a GET request
            ssl_client.write(b"GET / HTTP/1.0\r\n\r\n")

            # It gets a response
            assert b"google" in ssl_client.read(1024)

            # And when requesting the server certificate, it returns it
            assert ssl_client.get_received_chain()
        finally:
            ssl_client.shutdown()

    def test_get_dh_info_ecdh(self, ssl_client_cls: _SslClientTypes) -> None:
        with S_Server_OpenSSL_1_0_2(cipher="ECDHE-RSA-AES256-SHA") as server:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((server.hostname, server.port))

            ssl_client = ssl_client_cls(
                tls_version=TlsVersionEnum.TLS_1_2,
                underlying_socket=sock,
                ssl_verify=OpenSslVerifyEnum.NONE,
            )

            try:
                ssl_client.do_handshake()
            finally:
                ssl_client.shutdown()

            dh_info = ssl_client.get_ephemeral_key()

            assert isinstance(dh_info, NistEcDhKeyExchangeInfo)
            assert dh_info.type == OpenSslEvpPkeyEnum.EC
            assert dh_info.size > 0
            assert len(dh_info.public_bytes) > 0
            assert len(dh_info.x) > 0
            assert len(dh_info.y) > 0

    def test_get_dh_info_dh(self, ssl_client_cls: _SslClientTypes) -> None:
        with S_Server_OpenSSL_1_0_2(cipher="DHE-RSA-AES256-SHA") as server:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((server.hostname, server.port))

            ssl_client = ssl_client_cls(
                tls_version=TlsVersionEnum.TLS_1_2,
                underlying_socket=sock,
                ssl_verify=OpenSslVerifyEnum.NONE,
            )

            try:
                ssl_client.do_handshake()
            finally:
                ssl_client.shutdown()

            dh_info = ssl_client.get_ephemeral_key()

            assert isinstance(dh_info, DhEphemeralKeyInfo)
            assert dh_info.type == OpenSslEvpPkeyEnum.DH
            assert dh_info.size > 0
            assert len(dh_info.public_bytes) > 0
            assert len(dh_info.prime) > 0
            assert len(dh_info.generator) > 0

    def test_get_dh_info_no_dh(self, ssl_client_cls: _SslClientTypes) -> None:
        with S_Server_OpenSSL_1_0_2(cipher="AES256-SHA") as server:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((server.hostname, server.port))

            ssl_client = ssl_client_cls(
                tls_version=TlsVersionEnum.TLS_1_2,
                underlying_socket=sock,
                ssl_verify=OpenSslVerifyEnum.NONE,
            )

            try:
                ssl_client.do_handshake()
            finally:
                ssl_client.shutdown()

            dh_info = ssl_client.get_ephemeral_key()

            assert dh_info is None


@pytest.mark.parametrize("ssl_client_cls", [SslClient_OpenSSL_1_1_1, SslClient_OpenSSL_4_0_0])
class TestOnline_SslClient_OpenSSL_1_1_1_and_4_0_0:
    def test_get_dh_info_ecdh_p256(self, ssl_client_cls: _SslClientTypes) -> None:
        with S_Server_OpenSSL_1_1_1(cipher="ECDHE-RSA-AES256-SHA", groups="P-256") as server:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((server.hostname, server.port))

            ssl_client = ssl_client_cls(
                tls_version=TlsVersionEnum.TLS_1_2,
                underlying_socket=sock,
                ssl_verify=OpenSslVerifyEnum.NONE,
            )

            try:
                ssl_client.do_handshake()
            finally:
                ssl_client.shutdown()

            dh_info = ssl_client.get_ephemeral_key()

            assert isinstance(dh_info, NistEcDhKeyExchangeInfo)
            assert dh_info.type == OpenSslEvpPkeyEnum.EC
            assert dh_info.size == 256
            assert dh_info.curve_name == OpenSslGroupNameEnum.secp256r1
            assert len(dh_info.public_bytes) == 65
            assert len(dh_info.x) == 32
            assert len(dh_info.y) == 32

    def test_get_dh_info_ecdh_x25519(self, ssl_client_cls: _SslClientTypes) -> None:
        with S_Server_OpenSSL_1_1_1(cipher="ECDHE-RSA-AES256-SHA", groups="X25519") as server:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((server.hostname, server.port))

            ssl_client = ssl_client_cls(
                tls_version=TlsVersionEnum.TLS_1_2,
                underlying_socket=sock,
                ssl_verify=OpenSslVerifyEnum.NONE,
            )

            try:
                ssl_client.do_handshake()
            finally:
                ssl_client.shutdown()

            dh_info = ssl_client.get_ephemeral_key()

            assert isinstance(dh_info, EcDhEphemeralKeyInfo)
            assert dh_info.type == OpenSslEvpPkeyEnum.X25519
            assert dh_info.size == 253
            assert dh_info.curve_name == OpenSslGroupNameEnum.x25519
            assert len(dh_info.public_bytes) == 32

    def test_get_extended_master_secret_not_used(self, ssl_client_cls: _SslClientTypes) -> None:
        # Given a TLS server that does NOT support the Extended Master Secret extension
        with S_Server_OpenSSL_1_0_2() as server:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((server.hostname, server.port))

            # When a client connects to it
            ssl_client = ssl_client_cls(
                tls_version=TlsVersionEnum.TLS_1_2,
                underlying_socket=sock,
                ssl_verify=OpenSslVerifyEnum.NONE,
            )

            # Then, before the handshake, the client cannot tell if Extended Master Secret was used
            exms_support_before_handshake = ssl_client.get_extended_master_secret_support()
            assert exms_support_before_handshake == ExtendedMasterSecretSupportEnum.UNKNOWN

            try:
                ssl_client.do_handshake()
            finally:
                ssl_client.shutdown()

            # And after the handshake, the client can tell that Extended Master Secret was NOT used
            exms_support = ssl_client.get_extended_master_secret_support()
            assert exms_support == ExtendedMasterSecretSupportEnum.NOT_USED_IN_CURRENT_SESSION

    def test_get_extended_master_secret_used(self, ssl_client_cls: _SslClientTypes) -> None:
        # Given a TLS server that DOES support the Extended Master Secret extension
        with S_Server_OpenSSL_1_1_1() as server:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((server.hostname, server.port))

            # When a client connects to it
            ssl_client = ssl_client_cls(
                tls_version=TlsVersionEnum.TLS_1_2,
                underlying_socket=sock,
                ssl_verify=OpenSslVerifyEnum.NONE,
            )

            # Then, before the handshake, the client cannot tell if Extended Master Secret was used
            exms_support_before_handshake = ssl_client.get_extended_master_secret_support()
            assert exms_support_before_handshake == ExtendedMasterSecretSupportEnum.UNKNOWN

            try:
                ssl_client.do_handshake()
            finally:
                ssl_client.shutdown()

            # And after the handshake, the client can tell that Extended Master Secret was used
            exms_support = ssl_client.get_extended_master_secret_support()
            assert exms_support == ExtendedMasterSecretSupportEnum.USED_IN_CURRENT_SESSION

    def test_set_signature_algorithms(self, ssl_client_cls: _SslClientTypes) -> None:
        # Given a TLS server
        with S_Server_OpenSSL_1_1_1() as server:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((server.hostname, server.port))

            # And a client
            ssl_client = ssl_client_cls(
                tls_version=TlsVersionEnum.TLS_1_2,
                underlying_socket=sock,
                ssl_verify=OpenSslVerifyEnum.NONE,
            )
            # That's configured to use a specific signature algorithm
            ssl_client.set_signature_algorithms([(OpenSslDigestNidEnum.SHA256, OpenSslEvpPkeyEnum.RSA)])

            # When the client connects to the server, it succeeds
            try:
                ssl_client.do_handshake()
            finally:
                ssl_client.shutdown()

            # And the configured signature algorithm was used
            assert ssl_client.get_peer_signature_nid() == OpenSslDigestNidEnum.SHA256

    def test_set_signature_algorithms_but_not_supported(self, ssl_client_cls: _SslClientTypes) -> None:
        # Given a TLS server
        with S_Server_OpenSSL_1_1_1() as server:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((server.hostname, server.port))

            # And a client
            ssl_client = ssl_client_cls(
                tls_version=TlsVersionEnum.TLS_1_3,
                underlying_socket=sock,
                ssl_verify=OpenSslVerifyEnum.NONE,
            )
            # That's configured to use signature algorithms that are NOT supported
            ssl_client.set_signature_algorithms([(OpenSslDigestNidEnum.SHA512, OpenSslEvpPkeyEnum.EC)])

            # Then, when the client connects to the server, the handshake fails
            with pytest.raises(OpenSSLError, match="handshake failure"):
                ssl_client.do_handshake()
            ssl_client.shutdown()

    def test_client_authentication(self, ssl_client_cls: _SslClientTypes) -> None:
        # Given a server that requires client authentication
        with S_Server_OpenSSL_1_1_1(client_auth_config=ClientAuthConfigEnum.REQUIRED) as server:
            # And the client provides an invalid client certificate (actually the server cert)
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((server.hostname, server.port))

            ssl_client = ssl_client_cls(
                tls_version=TlsVersionEnum.TLS_1_3,
                underlying_socket=sock,
                ssl_verify=OpenSslVerifyEnum.NONE,
            )

            # When doing the handshake the right error is returned
            with pytest.raises(ClientCertificateRequested):
                ssl_client.do_handshake()


class TestOnline_SslClient_OpenSSL_1_0_2:
    def test_ssl_2(self) -> None:
        # Given a server that supports SSL 2.0
        with S_Server_OpenSSL_1_0_2() as server:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((server.hostname, server.port))

            ssl_client = SslClient_OpenSSL_1_0_2(
                tls_version=TlsVersionEnum.SSL_2_0,
                underlying_socket=sock,
                ssl_verify=OpenSslVerifyEnum.NONE,
                ignore_client_authentication_requests=True,
            )
            # When doing the special SSL 2.0 handshake, it succeeds
            try:
                ssl_client.do_handshake()
            finally:
                ssl_client.shutdown()

    def test_client_authentication(self) -> None:
        # Given a server that requires client authentication
        with S_Server_OpenSSL_1_1_1(client_auth_config=ClientAuthConfigEnum.REQUIRED) as server:
            # And the client provides an invalid client certificate (actually the server cert)
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((server.hostname, server.port))

            ssl_client = SslClient_OpenSSL_1_0_2(
                tls_version=TlsVersionEnum.TLS_1_2,
                underlying_socket=sock,
                ssl_verify=OpenSslVerifyEnum.NONE,
            )

            # When doing the handshake the right error is returned
            with pytest.raises(ClientCertificateRequested):
                ssl_client.do_handshake()


@pytest.mark.parametrize("ssl_client_cls", [SslClient_OpenSSL_1_1_1, SslClient_OpenSSL_4_0_0])
class TestOnlineTls13_SslClient_Openssl_1_1_1_and_4_0_0:
    def test(self, ssl_client_cls: _SslClientTypes) -> None:
        # Given a server that supports TLS 1.3
        with S_Server_OpenSSL_1_1_1() as server:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((server.hostname, server.port))

            ssl_client = ssl_client_cls(
                tls_version=TlsVersionEnum.TLS_1_3,
                underlying_socket=sock,
                ssl_verify=OpenSslVerifyEnum.NONE,
            )
            # When doing the TLS 1.3 handshake, it succeeds
            try:
                ssl_client.do_handshake()
            finally:
                ssl_client.shutdown()

    def test_set_ciphersuites(self, ssl_client_cls: _SslClientTypes) -> None:
        # Given a server that supports TLS 1.3
        with S_Server_OpenSSL_1_1_1() as server:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((server.hostname, server.port))

            # And a client that only supports a specific TLS 1.3 cipher suite
            ssl_client = ssl_client_cls(
                tls_version=TlsVersionEnum.TLS_1_3,
                underlying_socket=sock,
                ssl_verify=OpenSslVerifyEnum.NONE,
            )
            ssl_client.set_ciphersuites("TLS_CHACHA20_POLY1305_SHA256")

            # When doing the TLS 1.3 handshake, it succeeds
            try:
                ssl_client.do_handshake()
            finally:
                ssl_client.shutdown()

        # And client's cipher suite was used
        assert "TLS_CHACHA20_POLY1305_SHA256" == ssl_client.get_current_cipher_name()

    @staticmethod
    def _create_tls_1_3_session(
        server_host: str, server_port: int, ssl_client_cls: _SslClientTypes
    ) -> _nassl.SSL_SESSION:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        sock.connect((server_host, server_port))

        ssl_client = ssl_client_cls(
            tls_version=TlsVersionEnum.TLS_1_3,
            underlying_socket=sock,
            ssl_verify=OpenSslVerifyEnum.NONE,
        )

        try:
            ssl_client.do_handshake()
            ssl_client.write(S_Server_OpenSSL_1_1_1.HELLO_MSG)
            ssl_client.read(2048)
            session = ssl_client.get_session()

        finally:
            ssl_client.shutdown()
        return session

    def test_write_early_data_does_not_finish_handshake(self, ssl_client_cls: _SslClientTypes) -> None:
        # Given a server that supports TLS 1.3 and early data
        with S_Server_OpenSSL_1_1_1(max_early_data=512) as server:
            # That has a previous TLS 1.3 session with the server
            session = self._create_tls_1_3_session(server.hostname, server.port, ssl_client_cls)
            assert session

            # And the server accepts early data
            max_early = session.get_max_early_data()
            assert max_early > 0

            # When creating a new connection
            sock_early_data = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock_early_data.settimeout(5)
            sock_early_data.connect((server.hostname, server.port))

            ssl_client_early_data = ssl_client_cls(
                tls_version=TlsVersionEnum.TLS_1_3,
                underlying_socket=sock_early_data,
                ssl_verify=OpenSslVerifyEnum.NONE,
            )

            # That re-uses the previous TLS 1.3 session
            ssl_client_early_data.set_session(session)
            assert OpenSslEarlyDataStatusEnum.NOT_SENT == ssl_client_early_data.get_early_data_status()

            # When sending early data
            ssl_client_early_data.write_early_data(b"EARLY DATA")

            # It succeeds
            assert not ssl_client_early_data.is_handshake_completed()
            assert OpenSslEarlyDataStatusEnum.REJECTED == ssl_client_early_data.get_early_data_status()

            # And after completing the handshake, the early data was accepted
            ssl_client_early_data.do_handshake()
            assert OpenSslEarlyDataStatusEnum.ACCEPTED == ssl_client_early_data.get_early_data_status()

            ssl_client_early_data.shutdown()

    def test_write_early_data_fail_when_used_on_non_reused_session(self, ssl_client_cls: _SslClientTypes) -> None:
        # Given a server that supports TLS 1.3 and early data
        with S_Server_OpenSSL_1_1_1(max_early_data=512) as server:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((server.hostname, server.port))

            # That does NOT have a previous session with the server
            ssl_client = ssl_client_cls(
                tls_version=TlsVersionEnum.TLS_1_3,
                underlying_socket=sock,
                ssl_verify=OpenSslVerifyEnum.NONE,
            )

            # When sending early data
            # It fails
            with pytest.raises(OpenSSLError, match="you should not call"):
                ssl_client.write_early_data(b"EARLY DATA")

            ssl_client.shutdown()

    def test_write_early_data_fail_when_trying_to_send_more_than_max_early_data(
        self, ssl_client_cls: _SslClientTypes
    ) -> None:
        # Given a server that supports TLS 1.3 and early data
        with S_Server_OpenSSL_1_1_1(max_early_data=1) as server:
            # That has a previous TLS 1.3 session with the server
            session = self._create_tls_1_3_session(server.hostname, server.port, ssl_client_cls)
            assert session

            # And the server only accepts 1 byte of early data
            max_early = session.get_max_early_data()
            assert 1 == max_early

            # When creating a new connection
            sock_early_data = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock_early_data.settimeout(5)
            sock_early_data.connect((server.hostname, server.port))

            ssl_client_early_data = ssl_client_cls(
                tls_version=TlsVersionEnum.TLS_1_3,
                underlying_socket=sock_early_data,
                ssl_verify=OpenSslVerifyEnum.NONE,
            )

            # That re-uses the previous TLS 1.3 session
            ssl_client_early_data.set_session(session)
            assert OpenSslEarlyDataStatusEnum.NOT_SENT == ssl_client_early_data.get_early_data_status()

            # When sending too much early data
            # It fails
            with pytest.raises(OpenSSLError, match="too much early data"):
                ssl_client_early_data.write_early_data(
                    "GET / HTTP/1.1\r\nData: {}\r\n\r\n".format("*" * max_early).encode("ascii")
                )

            ssl_client_early_data.shutdown()


def _get_ech_config_list_bytes(pem_path: Path = S_Server_OpenSSL_4_0_0.ECH_CONFIG_PATH) -> bytes:
    # Extract the raw ECHConfigList bytes from the "ECHCONFIG" PEM section generated using:
    # openssl ech -public_name localhost -out ech-config.pem
    pem_text = pem_path.read_text()
    pem_body = pem_text.split("-----BEGIN ECHCONFIG-----")[1].split("-----END ECHCONFIG-----")[0]
    return base64.b64decode(pem_body.strip())


# A second ECH key/config that was NOT loaded onto S_Server_OpenSSL_4_0_0; used to simulate a client
# holding a stale ECHConfigList, generated using: openssl ech -public_name localhost -out ech-config-stale.pem
_STALE_ECH_CONFIG_PATH = S_Server_OpenSSL_4_0_0._ROOT_PATH / "ech-config-stale.pem"


def _get_client_hello_extension(client_hello_record: bytes, extension_type: int) -> bytes:
    """Return the data of the given extension in a TLS record containing a ClientHello."""
    # Skip the record header (5 bytes), the handshake header (4 bytes), the version (2 bytes) and the random (32 bytes)
    offset = 5 + 4 + 2 + 32
    session_id_len = client_hello_record[offset]
    offset += 1 + session_id_len
    (cipher_suites_len,) = struct.unpack_from("!H", client_hello_record, offset)
    offset += 2 + cipher_suites_len
    compression_methods_len = client_hello_record[offset]
    offset += 1 + compression_methods_len
    (extensions_len,) = struct.unpack_from("!H", client_hello_record, offset)
    offset += 2
    extensions_end = offset + extensions_len
    while offset < extensions_end:
        ext_type, ext_len = struct.unpack_from("!HH", client_hello_record, offset)
        offset += 4
        if ext_type == extension_type:
            return client_hello_record[offset : offset + ext_len]
        offset += ext_len
    raise ValueError(f"Extension {extension_type} not found in the ClientHello")


def _get_groups_sent_in_client_hello(
    ssl_client: SslClient_OpenSSL_4_0_0, server_sock: socket.socket
) -> dict[str, list[int]]:
    """Make the client send its ClientHello to server_sock and return the group IDs in its key_share and
    supported_groups extensions.
    """
    # The server does not send anything back, so the handshake fails after the ClientHello was sent
    server_sock.shutdown(socket.SHUT_WR)
    with pytest.raises(IOError, match="peer did not send data back"):
        ssl_client.do_handshake()

    record = server_sock.recv(5)
    (record_len,) = struct.unpack_from("!H", record, 3)
    while len(record) < 5 + record_len:
        record += server_sock.recv(5 + record_len - len(record))
    assert record[0] == 0x16  # Handshake record
    assert record[5] == 0x01  # ClientHello

    # key_share extension: client_shares length (2 bytes), then a list of group (2 bytes), key length (2 bytes), key
    key_share_ext = _get_client_hello_extension(record, 51)
    key_share_groups = []
    offset = 2
    while offset < len(key_share_ext):
        group_id, key_len = struct.unpack_from("!HH", key_share_ext, offset)
        key_share_groups.append(group_id)
        offset += 4 + key_len

    # supported_groups extension: list length (2 bytes), then a list of groups (2 bytes each)
    supported_groups_ext = _get_client_hello_extension(record, 10)
    supported_groups = [group_id for (group_id,) in struct.iter_unpack("!H", supported_groups_ext[2:])]
    return {"key_share": key_share_groups, "supported_groups": supported_groups}


_X25519MLKEM768_ID = 0x11EC
_X25519_ID = 0x001D
_SECP256R1_ID = 0x0017


class Test_SslClient_OpenSSL_4_0_0:
    @pytest.mark.parametrize(
        "all_groups, groups_with_key_share, expected_key_share_groups",
        [
            # Two key shares
            (
                [OpenSslGroupNameEnum.X25519MLKEM768, OpenSslGroupNameEnum.x25519, OpenSslGroupNameEnum.secp256r1],
                [OpenSslGroupNameEnum.X25519MLKEM768, OpenSslGroupNameEnum.x25519],
                [_X25519MLKEM768_ID, _X25519_ID],
            ),
            # One key share that is not for the first group
            (
                [OpenSslGroupNameEnum.x25519, OpenSslGroupNameEnum.X25519MLKEM768, OpenSslGroupNameEnum.secp256r1],
                [OpenSslGroupNameEnum.X25519MLKEM768],
                [_X25519MLKEM768_ID],
            ),
            # No key share specified: OpenSSL only sends a key share for the first group
            (
                [OpenSslGroupNameEnum.X25519MLKEM768, OpenSslGroupNameEnum.x25519, OpenSslGroupNameEnum.secp256r1],
                None,
                [_X25519MLKEM768_ID],
            ),
            (
                [OpenSslGroupNameEnum.x25519, OpenSslGroupNameEnum.X25519MLKEM768, OpenSslGroupNameEnum.secp256r1],
                None,
                [_X25519_ID],
            ),
        ],
    )
    def test_set_groups_with_key_share(
        self,
        all_groups: list[OpenSslGroupNameEnum],
        groups_with_key_share: list[OpenSslGroupNameEnum] | None,
        expected_key_share_groups: list[int],
    ) -> None:
        # Given a TLS 1.3 client configured with some groups and key shares
        client_sock, server_sock = socket.socketpair()
        with client_sock, server_sock:
            ssl_client = SslClient_OpenSSL_4_0_0(
                tls_version=TlsVersionEnum.TLS_1_3,
                underlying_socket=client_sock,
                ssl_verify=OpenSslVerifyEnum.NONE,
            )
            ssl_client.set_groups_list(all_groups, groups_with_key_share)

            # When the client sends its ClientHello
            groups_in_client_hello = _get_groups_sent_in_client_hello(ssl_client, server_sock)

        # Then it contains a key share for each expected group
        assert groups_in_client_hello["key_share"] == expected_key_share_groups

        # And all the groups are sent as supported groups, in the same order
        all_group_ids = {
            OpenSslGroupNameEnum.X25519MLKEM768: _X25519MLKEM768_ID,
            OpenSslGroupNameEnum.x25519: _X25519_ID,
            OpenSslGroupNameEnum.secp256r1: _SECP256R1_ID,
        }
        assert groups_in_client_hello["supported_groups"] == [all_group_ids[group] for group in all_groups]

    def test_set_groups_with_key_share_not_in_all_groups(self) -> None:
        # Given a TLS 1.3 client
        ssl_client = SslClient_OpenSSL_4_0_0(tls_version=TlsVersionEnum.TLS_1_3, ssl_verify=OpenSslVerifyEnum.NONE)

        # When setting a key share for a group that is not in the list of groups, it fails
        with pytest.raises(ValueError, match="not in all_groups"):
            ssl_client.set_groups_list(
                [OpenSslGroupNameEnum.x25519, OpenSslGroupNameEnum.secp256r1],
                groups_with_key_share=[OpenSslGroupNameEnum.X25519MLKEM768],
            )

    def test_set_groups_with_key_share_tls_1_2(self) -> None:
        # Given a TLS 1.2 client
        ssl_client = SslClient_OpenSSL_4_0_0(tls_version=TlsVersionEnum.TLS_1_2, ssl_verify=OpenSslVerifyEnum.NONE)

        # When setting key shares, it fails because key shares only exist in TLS 1.3
        with pytest.raises(ValueError, match="Key shares are not supported"):
            ssl_client.set_groups_list(
                [OpenSslGroupNameEnum.x25519, OpenSslGroupNameEnum.secp256r1],
                groups_with_key_share=[OpenSslGroupNameEnum.x25519],
            )

    def test_set_groups_secp192k1(self) -> None:
        # Given a server that supports a bunch of curves
        with S_Server_OpenSSL_1_1_1(
            cipher="ECDHE-RSA-AES256-SHA",
            groups="X25519:prime256v1:secp384r1:secp192k1",
        ) as server:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((server.hostname, server.port))

            # And a client that only supports a specific curve: SECP192K1
            ssl_client = SslClient_OpenSSL_4_0_0(
                tls_version=TlsVersionEnum.TLS_1_2,
                underlying_socket=sock,
                ssl_verify=OpenSslVerifyEnum.NONE,
            )
            configured_curve = OpenSslGroupNameEnum.secp192k1
            ssl_client.set_groups_list([configured_curve])

            # When the client connects to the server
            try:
                ssl_client.do_handshake()
            finally:
                ssl_client.shutdown()

            # The curve enabled in the client is the one that was used
            dh_info = ssl_client.get_ephemeral_key()
            assert isinstance(dh_info, EcDhEphemeralKeyInfo)
            assert dh_info.curve_name == configured_curve

    def test_set_groups_x448(self) -> None:
        # Given a server that supports a bunch of curves
        with S_Server_OpenSSL_1_1_1(
            cipher="ECDHE-RSA-AES256-SHA",
            groups="X25519:prime256v1:X448:secp384r1:secp192k1",
        ) as server:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((server.hostname, server.port))

            # And a client that only supports a specific curve: X448
            ssl_client = SslClient_OpenSSL_4_0_0(
                tls_version=TlsVersionEnum.TLS_1_2,
                underlying_socket=sock,
                ssl_verify=OpenSslVerifyEnum.NONE,
            )
            configured_curve = OpenSslGroupNameEnum.x448
            ssl_client.set_groups_list([configured_curve])

            # When the client connects to the server
            try:
                ssl_client.do_handshake()
            finally:
                ssl_client.shutdown()

            # The curve enabled in the client is the one that was used
            dh_info = ssl_client.get_ephemeral_key()
            assert isinstance(dh_info, EcDhEphemeralKeyInfo)
            assert dh_info.curve_name == configured_curve
            assert dh_info.type == OpenSslEvpPkeyEnum.X448
            assert dh_info.size == 448
            assert len(dh_info.public_bytes) == 56

    def test_set_groups_pq(self) -> None:
        # Given a server that supports some TLS 1.3 groups
        with S_Server_OpenSSL_4_0_0(
            cipher="ECDHE-RSA-AES256-SHA",
            groups="X25519MLKEM768:SecP256r1MLKEM768",
        ) as server:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((server.hostname, server.port))

            # And a client that is configured to use a specific group
            ssl_client = SslClient_OpenSSL_4_0_0(
                tls_version=TlsVersionEnum.TLS_1_3,
                underlying_socket=sock,
                ssl_verify=OpenSslVerifyEnum.NONE,
            )
            configured_group = OpenSslGroupNameEnum.X25519MLKEM768
            ssl_client.set_groups_list([configured_group])

            # When the client connects to the server
            try:
                ssl_client.do_handshake()
            finally:
                ssl_client.shutdown()

            # The group specified in the client is the one that was used
            assert ssl_client.get_group_name() == configured_group

            # And no ephemeral key is returned, as the server sends an encapsulated secret instead of a public key
            assert ssl_client.get_ephemeral_key() is None

    def test_set_groups_ffdhe_tls_1_3(self) -> None:
        # Given a server that only supports one of the ffdhe groups with TLS 1.3
        configured_group = OpenSslGroupNameEnum.ffdhe3072
        with S_Server_OpenSSL_4_0_0(
            groups=configured_group.value,
        ) as server:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((server.hostname, server.port))

            # And a client that is configured to only offer that same ffdhe group
            ssl_client = SslClient_OpenSSL_4_0_0(
                tls_version=TlsVersionEnum.TLS_1_3,
                underlying_socket=sock,
                ssl_verify=OpenSslVerifyEnum.NONE,
            )
            ssl_client.set_groups_list([configured_group])

            # When the client connects to the server, it succeeds
            try:
                ssl_client.do_handshake()
            finally:
                ssl_client.shutdown()

            # And the group specified in the client is the one that was used
            assert ssl_client.get_group_name() == configured_group.name

    def test_set_groups_ffdhe_tls_1_2(self) -> None:
        # Given a server that only supports one of the ffdhe groups with TLS 1.2
        configured_group = OpenSslGroupNameEnum.ffdhe3072
        with S_Server_OpenSSL_4_0_0(
            groups=configured_group.value,
        ) as server:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((server.hostname, server.port))

            # And a client that is configured to only offer that same ffdhe group, over TLS 1.2
            ssl_client = SslClient_OpenSSL_4_0_0(
                tls_version=TlsVersionEnum.TLS_1_2,
                underlying_socket=sock,
                ssl_verify=OpenSslVerifyEnum.NONE,
            )
            ssl_client.set_groups_list([configured_group])

            # When the client connects to the server, the handshake itself succeeds
            try:
                ssl_client.do_handshake()
            finally:
                ssl_client.shutdown()

            # And the right ephemeral key info was returned, proving ffdhe was actually negotiated
            dh_info = ssl_client.get_ephemeral_key()
            assert isinstance(dh_info, DhEphemeralKeyInfo)
            assert dh_info.size == 3072

            # But querying the negotiated group's name fails, because SSL_get0_group_name() cannot resolve
            #  ffdhe group names for a TLS 1.2 in this OpenSSL build (as a bug)
            with pytest.raises(ValueError, match="Could not determine the group's name"):
                ssl_client.get_group_name()

    def test_ech_status_success(self) -> None:
        # Given a server configured with an ECH key/config
        with S_Server_OpenSSL_4_0_0(enable_ech=True) as server:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((server.hostname, server.port))

            # And a client configured to attempt ECH using the server's ECHConfigList
            ssl_client = SslClient_OpenSSL_4_0_0(
                tls_version=TlsVersionEnum.TLS_1_3,
                underlying_socket=sock,
                ssl_verify=OpenSslVerifyEnum.NONE,
            )
            ssl_client.set_tlsext_host_name("localhost")
            ssl_client.set_ech_config(_get_ech_config_list_bytes())

            # When the client connects to the server, the handshake succeeds
            try:
                ssl_client.do_handshake()
            finally:
                ssl_client.shutdown()

            # And the ECH status shows that the inner (encrypted) ClientHello was used
            ech_status, inner_sni, outer_sni = ssl_client.get_ech_status()
            assert ech_status in (OpenSslEchStatusEnum.SUCCESS, OpenSslEchStatusEnum.BAD_NAME)
            assert inner_sni == "localhost"

            # And there is no retry config since ECH succeeded
            assert ssl_client.get_ech_retry_config() is None

    def test_ech_status_not_configured(self) -> None:
        # Given a server configured with an ECH key/config
        with S_Server_OpenSSL_4_0_0(enable_ech=True) as server:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((server.hostname, server.port))

            # And a client that does NOT attempt ECH
            ssl_client = SslClient_OpenSSL_4_0_0(
                tls_version=TlsVersionEnum.TLS_1_3,
                underlying_socket=sock,
                ssl_verify=OpenSslVerifyEnum.NONE,
            )
            ssl_client.set_tlsext_host_name("localhost")

            # When the client connects to the server, the handshake succeeds
            try:
                ssl_client.do_handshake()
            finally:
                ssl_client.shutdown()

            # The ECH status reflects that ECH was never configured on the client
            ech_status, inner_sni, outer_sni = ssl_client.get_ech_status()
            assert ech_status == OpenSslEchStatusEnum.NOT_CONFIGURED
            assert inner_sni is None
            assert outer_sni is None

    def test_ech_grease(self) -> None:
        # Given a server that does NOT support ECH
        with S_Server_OpenSSL_4_0_0() as server:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((server.hostname, server.port))

            # And a client that GREASEs ECH, without setting a real ECHConfig
            ssl_client = SslClient_OpenSSL_4_0_0(
                tls_version=TlsVersionEnum.TLS_1_3,
                underlying_socket=sock,
                ssl_verify=OpenSslVerifyEnum.NONE,
            )
            ssl_client.set_tlsext_host_name("localhost")
            ssl_client.enable_ech_grease()

            # When the client connects to the server, the handshake still succeeds
            try:
                ssl_client.do_handshake()
            finally:
                ssl_client.shutdown()

            # And the ECH status reflects that GREASE happened
            ech_status, inner_sni, outer_sni = ssl_client.get_ech_status()
            assert ech_status == OpenSslEchStatusEnum.GREASE

    def test_ech_grease_against_an_ech_enabled_server_returns_grease_ech(self) -> None:
        # Given a server that DOES support ECH
        with S_Server_OpenSSL_4_0_0(enable_ech=True) as server:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((server.hostname, server.port))

            # And a client that GREASEs ECH, without setting a real ECHConfig
            ssl_client = SslClient_OpenSSL_4_0_0(
                tls_version=TlsVersionEnum.TLS_1_3,
                underlying_socket=sock,
                ssl_verify=OpenSslVerifyEnum.NONE,
            )
            ssl_client.set_tlsext_host_name("localhost")
            ssl_client.enable_ech_grease()

            # When the client connects to the server, the handshake still succeeds
            try:
                ssl_client.do_handshake()
            finally:
                ssl_client.shutdown()

            # The ECH-enabled server could not decrypt the GREASE-d (fake) ECH extension, but, because it does
            # support ECH, it still returned retry_configs - which the client can detect via GREASE_ECH
            ech_status, inner_sni, outer_sni = ssl_client.get_ech_status()
            assert ech_status == OpenSslEchStatusEnum.GREASE_ECH
            assert ssl_client.get_ech_retry_config() == _get_ech_config_list_bytes()

    def test_ech_retry_config_returned_on_stale_config(self) -> None:
        # Given a server that supports ECH using one specific ECHConfig
        with S_Server_OpenSSL_4_0_0(enable_ech=True) as server:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((server.hostname, server.port))

            # And a client configured with a DIFFERENT (stale) ECHConfig that the server never loaded
            ssl_client = SslClient_OpenSSL_4_0_0(
                tls_version=TlsVersionEnum.TLS_1_3,
                underlying_socket=sock,
                ssl_verify=OpenSslVerifyEnum.NONE,
            )
            ssl_client.set_tlsext_host_name("localhost")
            ssl_client.set_ech_config(_get_ech_config_list_bytes(_STALE_ECH_CONFIG_PATH))

            # When the client connects to the server, the server cannot decrypt the (stale) inner ClientHello and
            # the connection is aborted, as OpenSSL's ECH client refuses to silently fall back to the outer/cleartext
            # identity when a real (non-GREASE) ECH attempt failed
            with pytest.raises(OpenSSLError, match="ech required"):
                ssl_client.do_handshake()
            ssl_client.shutdown()

            # But the ECH status shows the failure, and the server's current ECHConfig was returned so that a
            # real client could retry the connection with it
            ech_status, inner_sni, outer_sni = ssl_client.get_ech_status()
            assert ech_status in (OpenSslEchStatusEnum.FAILED_ECH, OpenSslEchStatusEnum.FAILED_ECH_BAD_NAME)
            assert ssl_client.get_ech_retry_config() == _get_ech_config_list_bytes()
