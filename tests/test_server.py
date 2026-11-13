from __future__ import annotations

import pytest

from py9p import Client, FileServer, Node, OREAD, OWRITE, RemoteError
from py9p.native import decode_dir


def _tree() -> Node:
    return Node.directory("", [
        Node.directory("cal", [
            Node.file("index", b"schema=calendar\n"),
            Node.file("2026-11-13", b"08:30  Dentist\n"),
        ]),
        Node.file("status", b"1 event\n"),
    ])


def _dir_names(data: bytes) -> list[str]:
    names: list[str] = []
    off = 0
    while off < len(data):
        size = int.from_bytes(data[off:off + 2], "little") + 2
        names.append(decode_dir(data[off:off + size]).name)
        off += size
    return names


def test_read_file_and_directory() -> None:
    with FileServer(_tree(), port=0) as server:
        with Client.connect_tcp("127.0.0.1", server.port) as client:
            client.negotiate()
            client.attach(fid=0)
            assert client.stat(0).qid.type & 0x80
            assert len(client.walk(0, 1, "cal")) == 1
            client.open(1, int(OREAD))
            assert _dir_names(client.read(1, 4096)) == ["2026-11-13", "index"]
            assert len(client.walk(1, 2, "index")) == 1
            client.open(2, int(OREAD))
            assert client.read(2, 4096) == b"schema=calendar\n"
            assert client.stat(2).name == "index"


def _entry_sizes(data: bytes) -> list[int]:
    sizes = []
    off = 0
    while off < len(data):
        size = int.from_bytes(data[off:off + 2], "little") + 2
        sizes.append(size)
        off += size
    return sizes


def test_directory_reads_return_whole_entries() -> None:
    tree = _tree()
    server = FileServer(tree, port=0)
    full = tree.child("cal").directory_bytes()
    sizes = _entry_sizes(full)
    assert len(sizes) == 2

    with server:
        with Client.connect_tcp("127.0.0.1", server.port) as client:
            client.negotiate()
            client.attach(fid=0)
            client.walk(0, 1, "cal")
            client.open(1, int(OREAD))
            # Large enough for one entry but not both.
            count = max(sizes)
            offset = 0
            chunks = []
            while True:
                chunk = client.read(1, count, offset)
                if not chunk:
                    break
                assert _entry_sizes(chunk) and sum(_entry_sizes(chunk)) == len(chunk)
                chunks.append(chunk)
                offset += len(chunk)
            assert b"".join(chunks) == full


def test_directory_reads_reject_misaligned_offsets() -> None:
    with FileServer(_tree(), port=0) as server:
        with Client.connect_tcp("127.0.0.1", server.port) as client:
            client.negotiate()
            client.attach(fid=0)
            client.walk(0, 1, "cal")
            client.open(1, int(OREAD))
            with pytest.raises(RemoteError):
                client.read(1, 4096, 1)
            with pytest.raises(RemoteError):
                client.read(1, 10, 0)


def test_server_is_read_only() -> None:
    with FileServer(_tree(), port=0) as server:
        with Client.connect_tcp("127.0.0.1", server.port) as client:
            client.negotiate()
            client.attach(fid=0)
            client.walk(0, 1, "status")
            with pytest.raises(RemoteError):
                client.open(1, int(OWRITE))


def test_root_for_can_select_per_attach_root() -> None:
    alice = Node.directory("", [Node.file("name", b"alice\n")])
    bob = Node.directory("", [Node.file("name", b"bob\n")])
    with FileServer(alice, port=0, root_for=lambda uname, aname: alice if uname == "alice" else bob) as server:
        with Client.connect_tcp("127.0.0.1", server.port) as client:
            client.negotiate()
            client.attach(fid=0, uname="bob")
            client.walk(0, 1, "name")
            client.open(1, int(OREAD))
            assert client.read(1, 4096) == b"bob\n"
