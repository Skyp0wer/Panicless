"""Clock and platform controls for the same reader used by the web and onion containers."""

import os
import socket
import struct
import time
from types import SimpleNamespace

import pytest

from panicless.stream import datagrams
from panicless.stream.model import SCOPE, State
from panicless.stream.monitor import Monitor

NS = 1_000_000_000
MS = 1_000_000
BASE = 1767180000 * NS


def event(i, kind="catalog"):
    return f"<190>Dec 26 13:02:09 myshop: v2|{kind}|200|1|0.019|{i}".encode()


def packet(raw, when):
    return raw, [(socket.SOL_SOCKET, 64, struct.pack("=qq", *divmod(when, NS)))], 0, None


class Local:
    def __init__(self):
        self.items = []
        self.enabled = False

    def setsockopt(self, level, name, value):
        assert (level, name, value) == (socket.SOL_SOCKET, 64, 1)
        self.enabled = True

    def pop(self):
        if not self.items:
            raise BlockingIOError
        return self.items.pop(0)

    def recvmsg(self, limit, size, flags):
        assert self.enabled and limit == 256 and size == socket.CMSG_SPACE(16)
        assert flags == getattr(socket, "MSG_CMSG_CLOEXEC", 0)
        return self.pop()

    def recv(self, limit):
        assert not self.enabled and limit == 256
        return self.pop()[0]


class Clock:
    base = BASE
    now = 0

    def time_ns(self):
        return self.base + self.now

    def monotonic_ns(self):
        return self.now

    def current(self):
        return 121 + self.now / NS


@pytest.fixture
def lab(monkeypatch):
    s = Local()
    t = Clock()
    monkeypatch.setattr(datagrams, "time", t)
    monkeypatch.setattr(datagrams, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(
        datagrams, "os", SimpleNamespace(uname=lambda: SimpleNamespace(machine="aarch64"))
    )
    reader = datagrams.DatagramReader(s)
    assert reader.stamped
    return s, t, reader, Monitor.for_datagrams(State(scope=SCOPE), t.current())


def test_64_at_a_time_and_real_acceleration(lab):
    s, t, reader, m = lab
    # 7 steady groups, followed by two genuinely fast ones, delivered together.
    t.now = 2 * NS
    for i in range(1, 181):
        stamp = 10 * MS * min(i, 140) + MS * max(0, i - 140)
        s.items.append(packet(event(i), BASE + stamp))
    for n in (64, 128, 180):
        reader.collect(m, t.current)
        assert m.snapshot(t.current()).total == n
    assert [w.phase for w in m.state.history][-4:] == ["normal", "normal", "watch", "alert"]
    assert m.state.active.groups == 7 and m.state.alerts == 1 and m.state.excluded == 2
    assert all(w.at == 123 for w in m.state.history)
    assert m.state.last_alert.changes[0].metric == "pace"


@pytest.mark.parametrize("delta", [3 * NS, -3 * NS, 2 * MS, -2 * MS])
def test_clock_jump_discards_timing_until_empty_including_next_callback(lab, delta):
    s, t, reader, m = lab
    t.now = NS
    for i in range(1, 11):
        s.items.append(packet(event(i), BASE + i * 10 * MS))
    reader.collect(m, t.current)
    assert m.snapshot(t.current()).partial == 10
    t.now = 2 * NS
    t.base += delta
    for i in range(11, 101):
        s.items.append(packet(event(i), t.base + i * 10 * MS))
    reader.collect(m, t.current)
    assert len(s.items) == 26
    reader.collect(m, t.current)
    assert m.state.history[0].values.values["pace"] == pytest.approx(19)
    assert all(w.values.values["pace"] == 950 for w in m.state.history[1:])
    assert not m.state.gaps and not m.state.invalid
    t.now = 3 * NS
    s.items.extend(packet(event(i), t.base + 2 * NS + i * MS * 5) for i in range(101, 121))
    reader.collect(m, t.current)
    assert m.state.last.values.values["pace"] == pytest.approx(200)


@pytest.mark.parametrize(
    "mode",
    [
        "no-data",
        "mistyped",
        "level",
        "short",
        "future",
        "too-old",
        "reordered",
        "duplicate",
        "truncated",
        "bad-ns",
        "negative",
    ],
)
def test_unusable_timing_never_hides_a_valid_event(lab, mode):
    s, t, reader, m = lab
    t.now = 40 * NS
    for i in range(1, 41):
        msg = packet(event(i), BASE + 39 * NS + i * 10 * MS)
        if i == 12:
            f, control, flags, peer = msg
            level, kind, data = control[0]
            modified = {
                "no-data": [],
                "mistyped": [(level, 1000, data)],
                "level": [(level + 1, kind, data)],
                "short": [(level, kind, data[:8])],
                "future": packet(f, BASE + t.now + 1)[1],
                "too-old": packet(f, BASE)[1],
                "reordered": packet(f, BASE + 39 * NS + 9 * 10 * MS)[1],
                "duplicate": control * 2,
                "truncated": control,
                "bad-ns": [(level, kind, struct.pack("=qq", BASE // NS + 38, NS + 120 * MS))],
                "negative": [(level, kind, struct.pack("=qq", -1, 7))],
            }[mode]
            msg = (f, modified, socket.MSG_CTRUNC if mode == "truncated" else flags, peer)
        s.items.append(msg)
    reader.collect(m, t.current)
    assert [v.values.values["pace"] for v in m.state.history] == [950, 100]
    snap = m.snapshot(t.current())
    assert snap.total == 40 and snap.minute == 40 and snap.delivery == "live"
    assert not m.state.invalid and not m.state.gaps


@pytest.mark.parametrize("connected,delivery", [(False, "waiting"), (True, "degraded")])
def test_truncated_body_is_not_a_valid_signal(lab, connected, delivery):
    s, t, reader, m = lab
    if connected:
        s.items.append(packet(event(1), BASE))
    valid, control, _, _ = packet(event(2), BASE)
    s.items.append((valid, control, socket.MSG_TRUNC, None))
    reader.collect(m, t.current)
    snap = m.snapshot(t.current())
    assert m.state.invalid == 1 and snap.delivery == delivery
    assert snap.total == int(connected) and not snap.partial


@pytest.mark.parametrize("flags", [0, socket.MSG_CTRUNC, socket.MSG_TRUNC])
def test_unneeded_file_descriptors_closed_even_if_control_truncated(flags):
    with open(os.devnull, "rb") as source:
        fds = [os.dup(source.fileno()) for _ in range(2)]
        control = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("ii", *fds))]
        assert datagrams._timestamp(control, flags) is None
        for fd in fds:
            with pytest.raises(OSError):
                os.fstat(fd)
        assert source.read() == b""


@pytest.mark.parametrize(
    "os_name,arch,attempt",
    [
        ("darwin", "arm64", False),
        ("linux", "s390x", False),
        ("linux", "riscv64", False),
        ("linux", "aarch64", True),
        ("linux", "x86_64", True),
    ],
)
def test_no_platform_support_preserves_normal_reader(monkeypatch, os_name, arch, attempt):
    s = Local()
    seen = []

    def unavailable(*args):
        seen.append(args)
        raise OSError("option unavailable")

    monkeypatch.setattr(s, "setsockopt", unavailable)
    monkeypatch.setattr(datagrams, "sys", SimpleNamespace(platform=os_name))
    monkeypatch.setattr(
        datagrams, "os", SimpleNamespace(uname=lambda: SimpleNamespace(machine=arch))
    )
    reader = datagrams.DatagramReader(s)
    assert not reader.stamped and bool(seen) == attempt
    m = Monitor(State(scope=SCOPE), 0)
    for i in range(1, 21):
        s.items.append(packet(event(i), BASE))
        reader.collect(m, lambda i=i: i / 20)
    assert m.state.last.values.values["pace"] == pytest.approx(20)


def test_local_socket_stamp_precedes_read_when_kernel_supports_it():
    sender, receiver = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    with sender, receiver:
        receiver.setblocking(False)
        reader = datagrams.DatagramReader(receiver)
        start = time.monotonic_ns()
        assert sender.send(event(1)) == len(event(1))
        end = time.monotonic_ns()
        time.sleep(0.015)
        raw, at = reader._read()
        assert raw == event(1)
        if reader.stamped:
            assert at is not None and start - 2 * MS <= at <= end + 2 * MS
        else:
            assert at is None
