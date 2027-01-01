"""Key exchange verdicts against a server that behaves in one specific way at a time.

Each test starts a real TCP server that reads the ClientHello, looks at which
groups were offered, and answers like a particular kind of deployment. No TLS
library is involved, so the result does not depend on the local OpenSSL.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
import contextlib
import shutil
import socket
import ssl
import struct
import subprocess
import threading
import time

import pytest

import pqaudit
from pqaudit import ssh, tls
from pqaudit.policy import evaluate_policy
from pqaudit.report import AuditReport, fails_pq_kex_policy, render_text
from pqaudit.risk import build_remediation_plan

X25519, P256 = 0x001D, 0x0017
HYBRID, P384_1024, PURE_1024, KYBER_DRAFT = 0x11EC, 0x11ED, 0x0202, 0x6399
HANDSHAKE_FAILURE, PROTOCOL_VERSION = 40, 70

ALERT = "alert"
CLOSE = "close"
RESET = "reset"
SILENT = "silent"
FRAGMENT = "fragment"  # the first bytes of a ServerHello, then a close


class _Offer(list):
    """The groups one ClientHello offered, and the length of its record."""

    size = 0


def _offered_groups(record: bytes) -> list[int]:
    body = record[5 + 4 :]
    pos = 2 + 32
    pos += 1 + body[pos]
    pos += 2 + struct.unpack("!H", body[pos : pos + 2])[0]
    pos += 1 + body[pos]
    end = pos + 2 + struct.unpack("!H", body[pos : pos + 2])[0]
    pos += 2
    while pos < end:
        ext, length = struct.unpack("!HH", body[pos : pos + 4])
        data = body[pos + 4 : pos + 4 + length]
        if ext == 0x000A:
            return list(struct.unpack(f"!{(len(data) - 2) // 2}H", data[2:]))
        pos += 4 + length
    return []


def _server_hello(group: int | None, *, cipher: int = 0x1302) -> bytes:
    if group is None:  # TLS 1.2: no supported_versions, no key_share
        exts = b""
        cipher = 0xC02F
    else:
        exts = struct.pack("!HHH", 0x002B, 2, 0x0304) + struct.pack("!HHH", 0x0033, 2, group)
    body = b"\x03\x03" + b"\x11" * 32 + b"\x00" + struct.pack("!H", cipher) + b"\x00"
    body += struct.pack("!H", len(exts)) + exts
    msg = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(msg)) + msg


Reply = int | None | str | tuple[str, int]


@contextlib.contextmanager
def _server(answer: Callable[[list[int], int], Reply]) -> Iterator[tuple[int, list[list[int]]]]:
    """Serve answer(offered_groups, nth_connection); yield the port and what was offered."""
    seen: list[list[int]] = []
    held: list[socket.socket] = []
    listener = socket.create_server(("127.0.0.1", 0))

    def loop() -> None:
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            try:
                header = conn.recv(5, socket.MSG_WAITALL)
                if len(header) < 5:
                    conn.close()
                    continue
                size = struct.unpack("!H", header[3:5])[0]
                record = header + conn.recv(size, socket.MSG_WAITALL)
                offered = _Offer(_offered_groups(record))
                offered.size = len(record)
                seen.append(offered)
                reply = answer(offered, len(seen))
                if reply == SILENT:
                    held.append(conn)
                    continue
                if reply == RESET:  # an RST instead of a FIN
                    conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                elif reply == FRAGMENT:
                    conn.sendall(_server_hello(X25519)[:20])
                elif isinstance(reply, tuple):
                    conn.sendall(b"\x15\x03\x03\x00\x02\x02" + bytes([reply[1]]))
                elif reply not in (CLOSE, RESET, FRAGMENT):
                    assert reply is None or isinstance(reply, int)
                    conn.sendall(_server_hello(reply))
                conn.close()
            except OSError:
                conn.close()

    thread = threading.Thread(target=loop, daemon=True)
    thread.start()
    try:
        yield listener.getsockname()[1], seen
    finally:
        listener.close()
        for conn in held:
            conn.close()


def _picks(*preference: int, otherwise: Reply = (ALERT, HANDSHAKE_FAILURE)) -> Callable[[list[int], int], Reply]:
    """A server that walks its own preference order and takes the first offered group."""

    def answer(offered: list[int], _n: int) -> Reply:
        return next((g for g in preference if g in offered), otherwise)

    return answer


def _probe(answer: Callable[[list[int], int], Reply], timeout: float = 2.0) -> tuple[tls.KeyExchangeProbe, int]:
    with _server(answer) as (port, seen):
        result = tls.probe_key_exchange("127.0.0.1", port, timeout=timeout)
        return result, len(seen)


def test_hybrid_first_server_needs_only_one_handshake():
    result, connections = _probe(_picks(HYBRID, X25519))
    assert (result.status, result.negotiated_group) == ("negotiated", "X25519MLKEM768")
    assert result.supported_group is None
    assert connections == 1


def test_server_that_supports_hybrid_but_prefers_classical_is_not_called_classical_only():
    result, _ = _probe(_picks(X25519, HYBRID))
    assert result.status == "supported_not_preferred"
    assert result.negotiated_group == "X25519"
    assert result.supported_group == "X25519MLKEM768"


@pytest.mark.parametrize("refusal", [(ALERT, HANDSHAKE_FAILURE), CLOSE])
def test_classical_only_server_is_a_refusal_and_not_a_middlebox_drop(refusal):
    result, _ = _probe(_picks(X25519, P256, otherwise=refusal))
    assert (result.status, result.negotiated_group) == ("not_found", "X25519")
    assert result.middlebox_drop is False


@pytest.mark.parametrize(
    ("group", "name"), [(P384_1024, "SecP384r1MLKEM1024"), (PURE_1024, "MLKEM1024")]
)
def test_ml_kem_1024_only_servers_are_recognised(group, name):
    # CNSA 2.0 deployments. Pure ML-KEM-1024 is not in the first offer, so the
    # server answers that with an alert and must be asked again.
    result, _ = _probe(_picks(group))
    assert (result.status, result.negotiated_group) == ("negotiated", name)
    assert result.middlebox_drop is False


def test_an_alert_to_everything_is_never_reported_as_a_dropped_packet():
    result, _ = _probe(lambda _offered, _n: (ALERT, HANDSHAKE_FAILURE))
    assert (result.status, result.negotiated_group, result.middlebox_drop) == ("not_found", None, False)
    with _server(lambda _offered, _n: (ALERT, HANDSHAKE_FAILURE)) as (port, _seen):
        assert tls.probe_tls13_hybrid_group("127.0.0.1", port, timeout=2.0) == (None, False)


def test_server_without_tls13_is_not_asked_twice():
    for reply in ((ALERT, PROTOCOL_VERSION), None):
        result, connections = _probe(lambda _offered, _n, reply=reply: reply)
        assert (result.status, result.negotiated_group) == ("not_found", None)
        assert connections == 1


def test_middlebox_drop_needs_a_small_hello_that_gets_through():
    def drops_large_hello(offered: list[int], _n: int) -> Reply:
        return SILENT if HYBRID in offered else X25519

    result, connections = _probe(drops_large_hello, timeout=0.3)
    assert (result.status, result.middlebox_drop) == ("blocked", True)
    assert result.negotiated_group == "X25519"
    assert connections == 4  # hybrid, small classical, same-size classical, hybrid again
    with _server(drops_large_hello) as (port, _seen):
        assert tls.probe_tls13_hybrid_group("127.0.0.1", port, timeout=0.3) == (None, True)


def test_one_lost_connection_is_not_a_middlebox_drop():
    result, _ = _probe(
        lambda offered, n: SILENT if n == 1 else (HYBRID if HYBRID in offered else X25519), timeout=0.3
    )
    assert (result.status, result.middlebox_drop) == ("negotiated", False)


def test_a_server_that_never_answers_is_unknown_and_not_a_middlebox_drop():
    result, _ = _probe(lambda _offered, _n: SILENT, timeout=0.3)
    assert (result.status, result.middlebox_drop) == ("unknown", False)


def test_a_path_that_drops_every_large_hello_is_size_intolerance():
    def drops_long_records(offered: _Offer, _n: int) -> Reply:
        return SILENT if offered.size > 1000 else X25519

    result, connections = _probe(drops_long_records, timeout=0.3)
    assert (result.status, result.middlebox_drop, result.intolerance) == ("blocked", True, "size")
    assert result.attempts == (
        ("hybrid", "timeout"),
        ("classical", "reply"),
        ("classical-padded", "timeout"),
        ("hybrid-repeat", "timeout"),
    )
    assert connections == 4


def test_a_box_that_drops_the_ml_kem_share_but_not_the_size_is_ml_kem_intolerance():
    sizes: list[int] = []

    def drops_hybrid_groups(offered: _Offer, _n: int) -> Reply:
        sizes.append(offered.size)
        return SILENT if HYBRID in offered else X25519

    result, _ = _probe(drops_hybrid_groups, timeout=0.3)
    assert (result.status, result.middlebox_drop, result.intolerance) == ("blocked", True, "mlkem")
    assert [label for label, _ in result.attempts] == ["hybrid", "classical", "classical-padded", "hybrid-repeat"]
    assert result.attempts[2] == ("classical-padded", "reply")
    hybrid, small, padded, _again = sizes
    assert padded == hybrid > small


def test_a_hybrid_hello_lost_once_and_then_answered_is_negotiated():
    result, _ = _probe(
        lambda offered, n: SILENT if n == 1 else (HYBRID if HYBRID in offered else X25519), timeout=0.3
    )
    assert (result.status, result.negotiated_group) == ("negotiated", "X25519MLKEM768")
    assert (result.middlebox_drop, result.intolerance) == (False, None)
    assert result.attempts[-1] == ("hybrid-repeat", "reply")


def test_a_sequence_that_does_not_add_up_is_unknown_and_unresolved():
    # The same-size classical hello is lost, yet the hybrid one is then answered
    # with a classical group: neither cause fits.
    result, _ = _probe(lambda _offered, n: SILENT if n in (1, 3) else X25519, timeout=0.3)
    assert (result.status, result.middlebox_drop, result.intolerance) == ("unknown", False, "unresolved")


@pytest.mark.parametrize(
    ("reply", "ending"),
    [(SILENT, "timeout"), (RESET, "reset"), (CLOSE, "closed"), (FRAGMENT, "fragmented")],
)
def test_how_each_attempt_ended_is_recorded(reply, ending):
    result, _ = _probe(lambda _offered, _n, reply=reply: reply, timeout=0.3)
    assert result.status == "unknown"
    assert result.attempts == (("hybrid", ending), ("classical", ending))


def test_answers_and_alerts_are_recorded_as_endings_too():
    result, _ = _probe(_picks(X25519, otherwise=(ALERT, HANDSHAKE_FAILURE)))
    assert result.attempts == (("hybrid", "reply"), ("pq-only", "alert"))


def _extensions(record: bytes) -> list[tuple[int, bytes]]:
    body = record[5 + 4 :]
    pos = 2 + 32
    pos += 1 + body[pos]
    pos += 2 + struct.unpack("!H", body[pos : pos + 2])[0]
    pos += 1 + body[pos]
    end = pos + 2 + struct.unpack("!H", body[pos : pos + 2])[0]
    pos += 2
    found = []
    while pos < end:
        ext, length = struct.unpack("!HH", body[pos : pos + 4])
        found.append((ext, body[pos + 4 : pos + 4 + length]))
        pos += 4 + length
    assert pos == end == len(body)
    return found


def test_a_padded_classical_hello_is_as_long_as_the_hybrid_one_and_otherwise_the_same():
    hybrid = tls.build_tls13_client_hello("example.com")
    plain = tls.build_tls13_client_hello("example.com", offer_hybrid_pqc=False)
    padded = tls.build_tls13_client_hello("example.com", offer_hybrid_pqc=False, pad_to=len(hybrid))
    assert len(padded) == len(hybrid) > len(plain) + 1000
    assert struct.unpack("!H", padded[3:5])[0] == len(padded) - 5
    assert int.from_bytes(padded[6:9], "big") == len(padded) - 9
    *same, (kind, filler) = _extensions(padded)
    assert same == _extensions(plain)
    assert kind == 0x0015 and filler == bytes(len(filler))
    suites = slice(9 + 2 + 32 + 1 + 32, 9 + 2 + 32 + 1 + 32 + 2 + 12)
    assert padded[suites] == plain[suites]  # the same cipher suites, after a session id of the same length
    assert tls.build_tls13_client_hello("example.com", offer_hybrid_pqc=False, pad_to=100)[5:6] == b"\x01"
    assert len(tls.build_tls13_client_hello("example.com", offer_hybrid_pqc=False, pad_to=100)) == len(plain)


def test_unreachable_host_is_an_error_after_one_attempt(monkeypatch):
    with socket.create_server(("127.0.0.1", 0)) as sock:
        port = sock.getsockname()[1]
    attempts = []
    real = tls._open_socket
    monkeypatch.setattr(tls, "_open_socket", lambda *a, **k: (attempts.append(1), real(*a, **k))[1])
    probe = tls.probe_tls_endpoint("127.0.0.1", port, timeout=1.0)
    assert probe.error and probe.pq_status == "unknown"
    assert len(attempts) == 1


def test_host_names_that_cannot_be_encoded_are_an_error_and_not_a_crash():
    probe = tls.probe_tls_endpoint("a" * 70 + ".example", timeout=1.0)
    assert probe.error and "host name" in probe.error


def _endpoint(answer, monkeypatch, library=None, timeout: float = 2.0) -> tls.TLSProbeResult:
    """Full endpoint probe where the local TLS library behaves as `library` says."""

    def refuse(*_args, **_kwargs):
        raise ssl.SSLError(1, "sslv3 alert handshake failure")

    monkeypatch.setattr(tls, "_library_handshake", library or refuse)
    with _server(answer) as (port, _seen):
        return tls.probe_tls_endpoint("127.0.0.1", port, timeout=timeout)


def test_verdict_survives_when_the_local_tls_library_cannot_connect(monkeypatch):
    probe = _endpoint(_picks(PURE_1024), monkeypatch)
    assert probe.error is None
    assert (probe.protocol, probe.negotiated_group) == ("TLSv1.3", "MLKEM1024")
    assert probe.cipher_name == "TLS_AES_256_GCM_SHA384"
    assert probe.cert_trusted is None and probe.cert_key_algorithm is None
    assert fails_pq_kex_policy(tls_probes=(probe,), require_mlkem=True) is False
    primitives = {i.finding.primitive for i in tls.discoveries_from_tls_probe(probe)}
    assert "ML-KEM-1024 (FIPS 203)" in primitives


@pytest.mark.parametrize(
    ("drops", "cause", "says"),
    [
        (lambda offered: offered.size > 1000, "size", "a same-size classical hello was also dropped"),
        (lambda offered: HYBRID in offered, "mlkem", "although a same-size classical one gets through"),
    ],
    ids=["size", "mlkem"],
)
def test_the_warning_names_the_cause_and_how_the_hybrid_hellos_ended(monkeypatch, drops, cause, says):
    probe = _endpoint(lambda offered, _n: SILENT if drops(offered) else X25519, monkeypatch, timeout=0.3)
    assert (probe.pq_status, probe.middlebox_intolerance, probe.middlebox_cause) == ("blocked", True, cause)
    text = tls.describe_tls_probe(probe)
    assert says in text and "the hybrid attempts ended in: timeout, timeout" in text
    assert "one vantage point" in text and "another network" in text
    details = [i.detail for i in tls.discoveries_from_tls_probe(probe)]
    assert any(says in d and "middlebox" in d for d in details)
    data = probe.to_dict()
    assert data["middlebox_cause"] == cause and data["middlebox_intolerance"] is True
    assert [a["label"] for a in data["probe_attempts"]] == ["hybrid", "classical", "classical-padded", "hybrid-repeat"]


def test_nothing_learned_is_still_an_error(monkeypatch):
    probe = _endpoint(lambda _offered, _n: (ALERT, HANDSHAKE_FAILURE), monkeypatch)
    assert probe.error and "handshake failure" in probe.error
    assert fails_pq_kex_policy(tls_probes=(probe,)) is True


def _untrusting_library(host, port, timeout, starttls, context, addresses, *, verified):
    if verified:
        exc = ssl.SSLCertVerificationError(1, "certificate verify failed")
        exc.verify_message = "self-signed certificate"
        raise exc
    assert context.verify_mode is ssl.CERT_NONE
    return tls._LibraryHandshake("TLSv1.3", "TLS_AES_256_GCM_SHA384", 256, None, {}, None, None, None)


def test_an_untrusted_certificate_does_not_hide_the_key_exchange(monkeypatch):
    probe = _endpoint(_picks(HYBRID, X25519), monkeypatch, _untrusting_library)
    assert probe.error is None
    assert (probe.pq_status, probe.negotiated_group) == ("negotiated", "X25519MLKEM768")
    assert (probe.cert_trusted, probe.cert_trust_error) == (False, "self-signed certificate")
    assert "cert not trusted: self-signed certificate" in tls.describe_tls_probe(probe)
    assert probe.to_dict()["cert_trusted"] is False


def _report(probe: tls.TLSProbeResult) -> AuditReport:
    plan = build_remediation_plan(
        tls.discoveries_from_tls_probe(probe), data_lifetime_years=10.0, quantum_horizon_years=10.0
    )
    return AuditReport(
        environment=pqaudit.ScanResult("3.12", "OpenSSL", ()),
        data_lifetime_years=10.0,
        quantum_horizon_years=10.0,
        plan=plan,
        tls_probes=(probe,),
    )


def test_gates_judge_what_is_negotiated_and_the_advice_is_to_reorder(monkeypatch):
    probe = _endpoint(_picks(X25519, HYBRID), monkeypatch)
    assert probe.hybrid_pqc_supported is True  # it can
    assert probe.pq_kex_negotiated is False  # but it does not
    assert fails_pq_kex_policy(tls_probes=(probe,)) is True

    report = _report(probe)
    assert "MISSING_HYBRID_PQC_TRANSPORT" in {s.code for s in report.crypto_agility().signals}
    for policy in ("cnsa-2.0", "eo-14412", "hyperscaler-2029"):
        messages = [
            v.message for v in evaluate_policy(report, policy_id=policy).violations if "TLS_HYBRID" in v.rule
        ]
        assert len(messages) == 1 and "supports X25519MLKEM768" in messages[0]

    text = render_text(report)
    assert "supports X25519MLKEM768 but prefers the classical group" in text
    assert "Put the hybrid group first" in text
    assert "Enable TLS 1.3 with hybrid" not in text


def test_the_withdrawn_kyber_draft_does_not_count_as_ml_kem(monkeypatch):
    probe = _endpoint(_picks(KYBER_DRAFT, X25519), monkeypatch)
    assert probe.negotiated_group == "X25519Kyber768Draft00"
    assert fails_pq_kex_policy(tls_probes=(probe,)) is False
    assert fails_pq_kex_policy(tls_probes=(probe,), require_mlkem=True) is True
    rules = {v.rule for v in evaluate_policy(_report(probe), policy_id="eo-14412").violations}
    assert "EO-14412_TLS_HYBRID_REQUIRED" in rules


def test_addresses_pin_the_connection_but_not_the_name():
    with _server(_picks(HYBRID)) as (port, _seen):
        result = tls.probe_key_exchange(
            "does-not-resolve.invalid", port, timeout=2.0, addresses=("127.0.0.1",)
        )
    assert result.status == "negotiated"


@pytest.mark.skipif(shutil.which("openssl") is None, reason="needs the openssl command")
def test_a_real_self_signed_server_reports_both_facts(tmp_path):
    cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
         "-days", "90", "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
         "-keyout", str(key), "-out", str(cert)],
        check=True, capture_output=True,
    )  # fmt: skip
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    listener = socket.create_server(("127.0.0.1", 0))

    def loop() -> None:
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            with contextlib.suppress(OSError):
                context.wrap_socket(conn, server_side=True).close()

    threading.Thread(target=loop, daemon=True).start()
    try:
        probe = tls.probe_tls_endpoint("127.0.0.1", listener.getsockname()[1], timeout=3.0)
    finally:
        listener.close()
    assert probe.error is None
    assert probe.protocol == "TLSv1.3"
    assert probe.pq_status in ("negotiated", "not_found")  # depends on the OpenSSL running this test
    assert probe.negotiated_group in ("X25519MLKEM768", "X25519")
    assert probe.cert_trusted is False and "self" in (probe.cert_trust_error or "")
    assert probe.cert_subject == "commonName=localhost"  # the library withholds it for an untrusted certificate
    assert probe.cert_key_algorithm == "ecdsa"
    assert probe.cert_not_after and probe.cert_days_remaining is not None and probe.cert_days_remaining > 80


@pytest.mark.parametrize(
    ("opening", "probe"),
    [
        (b"\x16\x03\x03\x3f\x00", lambda port: tls.probe_key_exchange("127.0.0.1", port, timeout=0.5)),
        (b"220-", lambda port: tls.probe_tls_endpoint("127.0.0.1", port, timeout=0.5, starttls="smtp")),
        (b"SSH-", lambda port: ssh.probe_ssh_endpoint("127.0.0.1", port, timeout=0.5)),
    ],
    ids=["tls", "starttls", "ssh"],
)
def test_a_server_that_sends_one_byte_at_a_time_cannot_hold_a_probe(opening, probe):
    listener = socket.create_server(("127.0.0.1", 0))
    stop = time.monotonic() + 12

    def drip(conn: socket.socket) -> None:
        with conn, contextlib.suppress(OSError):
            conn.sendall(opening)
            while time.monotonic() < stop:
                conn.sendall(b"x")
                time.sleep(0.1)

    def loop() -> None:
        with contextlib.suppress(OSError):
            while True:
                threading.Thread(target=drip, args=(listener.accept()[0],), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    started = time.monotonic()
    try:
        result = probe(listener.getsockname()[1])
    finally:
        listener.close()
    assert time.monotonic() - started < 5
    assert result.error


def test_a_reply_cut_off_partway_says_how_many_bytes_came():
    result, _ = _probe(lambda _offered, _n: FRAGMENT, timeout=0.3)
    assert result.status == "unknown"
    assert "cut off after 20 bytes" in (result.error or "")
