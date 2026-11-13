"""Small read-only 9P2000 file server.

The protocol codec lives in :mod:`py9p.messages`/:mod:`py9p.native`; this
module adds the server dispatch and a simple in-memory file tree.

It is intentionally read-only.  Writes, creates and removes return
``Rerror``.  Authentication is not implemented; the server replies to
``Tauth`` with "authentication not required", and ``root_for`` can select
a different root for each attach.
"""

from __future__ import annotations

import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, Optional

from .constants import (
    DMDIR,
    DMEXEC,
    DMREAD,
    IOHDRSZ,
    MAXWELEM,
    OEXEC,
    OTRUNC,
    OWRITE,
    QTDIR,
)
from .io import read_message, write_message
from .messages import (
    Dir,
    Message,
    ProtocolError,
    Qid,
    Rattach,
    Rclunk,
    Rerror,
    Rflush,
    Ropen,
    Rread,
    Rstat,
    Rversion,
    Rwalk,
    Tattach,
    Tauth,
    Tclunk,
    Tcreate,
    Tflush,
    Topen,
    Tread,
    Tremove,
    Tstat,
    Tversion,
    Twalk,
    Twrite,
    Twstat,
)

__all__ = ["FileServer", "Node"]


@dataclass
class Node:
    """A node in the served file tree.

    Directories have ``data is None`` and children keyed by name.  Files
    have ``children == {}`` and ``data`` bytes.
    """

    name: str
    data: Optional[bytes] = None
    children: Dict[str, "Node"] = field(default_factory=dict)
    mode: Optional[int] = None
    mtime: int = field(default_factory=lambda: int(time.time()))
    uid: str = "none"
    gid: str = "none"
    muid: str = "none"
    qid_path: int = 0

    @classmethod
    def file(cls, name: str, data: bytes, **kwargs) -> "Node":
        return cls(name=name, data=bytes(data), **kwargs)

    @classmethod
    def directory(cls, name: str, children: Iterable["Node"] = (), **kwargs) -> "Node":
        node = cls(name=name, data=None, **kwargs)
        for child in children:
            node.add(child)
        return node

    @property
    def is_dir(self) -> bool:
        return self.data is None

    @property
    def effective_mode(self) -> int:
        if self.mode is not None:
            return int(self.mode)
        if self.is_dir:
            return int(DMDIR | DMREAD | DMEXEC)
        return int(DMREAD)

    def add(self, *children: "Node") -> "Node":
        for child in children:
            if not isinstance(child, Node):
                raise TypeError("children must be Node instances")
            self.children[child.name] = child
        return self

    def child(self, name: str) -> Optional["Node"]:
        if not self.is_dir:
            return None
        return self.children.get(name)

    def qid(self) -> Qid:
        return Qid(
            type=int(QTDIR if self.is_dir else 0),
            vers=0,
            path=int(self.qid_path),
        )

    def dir(self) -> Dir:
        length = 0 if self.is_dir else len(self.data or b"")
        return Dir(
            type=0,
            dev=0,
            qid=self.qid(),
            mode=self.effective_mode,
            atime=self.mtime,
            mtime=self.mtime,
            length=length,
            name=self.name,
            uid=self.uid,
            gid=self.gid,
            muid=self.muid,
        )

    def directory_bytes(self) -> bytes:
        if not self.is_dir:
            return b""
        return b"".join(
            child.dir().to_bytes()
            for child in sorted(self.children.values(), key=lambda n: n.name)
        )


@dataclass
class _Fid:
    node: Node
    opened: bool = False


def _directory_slice(data: bytes, offset: int, count: int) -> bytes:
    """Return whole stat entries starting at ``offset``.

    9P directory reads must contain an integral number of entries; some
    clients (Inferno among them) reject a reply that ends inside a stat
    structure.
    """
    entries: list[bytes] = []
    pos = 0
    while pos < len(data):
        if len(data) - pos < 2:
            raise ValueError("truncated directory entry")
        size = int.from_bytes(data[pos:pos + 2], "little") + 2
        if size < 2 or pos + size > len(data):
            raise ValueError("truncated directory entry")
        entries.append(data[pos:pos + size])
        pos += size

    start = 0
    index = 0
    while index < len(entries) and start < offset:
        start += len(entries[index])
        index += 1
    if start != offset:
        if offset >= len(data):
            return b""
        raise ValueError("unaligned directory read")

    out = bytearray()
    while index < len(entries) and len(out) + len(entries[index]) <= count:
        out += entries[index]
        index += 1
    if not out and index < len(entries):
        raise ValueError("read count too small for directory entry")
    return bytes(out)


class _Connection:
    def __init__(self, server: "FileServer", sock: socket.socket) -> None:
        self.server = server
        self.sock = sock
        self.fids: Dict[int, _Fid] = {}
        self.msize = server.msize

    def run(self) -> None:
        try:
            while True:
                try:
                    request = read_message(self.sock, max_size=self.msize)
                except (EOFError, OSError, ProtocolError):
                    return
                try:
                    response = self.handle(request)
                except Exception as exc:  # keep the server alive for one bad request
                    response = Rerror(ename=str(exc) or "server error", tag=request.tag)
                write_message(self.sock, response)
        finally:
            try:
                self.sock.close()
            except OSError:
                pass

    def _fid(self, fid: int) -> Optional[_Fid]:
        return self.fids.get(fid)

    def _readonly(self, request: Message) -> Rerror:
        return Rerror(ename="read-only file server", tag=request.tag)

    def handle(self, request: Message) -> Message:
        tag = request.tag
        if isinstance(request, Tversion):
            self.fids.clear()
            requested = int(request.msize)
            if requested < 256:
                return Rerror(ename="msize too small", tag=tag)
            self.msize = min(self.server.msize, requested)
            version = "9P2000" if request.version.startswith("9P2000") else "unknown"
            return Rversion(msize=self.msize, version=version, tag=tag)

        if isinstance(request, Tauth):
            return Rerror(ename="authentication not required", tag=tag)

        if isinstance(request, Tattach):
            root = self.server.root_for(request.uname, request.aname)
            self.fids[request.fid] = _Fid(root)
            return Rattach(qid=root.qid(), tag=tag)

        if isinstance(request, Twalk):
            fid = self._fid(request.fid)
            if fid is None:
                return Rerror(ename="unknown fid", tag=tag)
            if request.newfid != request.fid and request.newfid in self.fids:
                return Rerror(ename="fid in use", tag=tag)
            node = fid.node
            qids: list[Qid] = []
            for i, name in enumerate(request.wname):
                if i >= MAXWELEM:
                    break
                child = node.child(name)
                if child is None:
                    if not qids:
                        return Rerror(ename="file not found", tag=tag)
                    break
                node = child
                qids.append(node.qid())
            self.fids[request.newfid] = _Fid(node)
            return Rwalk(wqid=tuple(qids), tag=tag)

        if isinstance(request, Topen):
            fid = self._fid(request.fid)
            if fid is None:
                return Rerror(ename="unknown fid", tag=tag)
            mode = int(request.mode)
            if mode & (int(OWRITE) | int(OTRUNC)):
                return Rerror(ename="read-only file server", tag=tag)
            if mode & int(OEXEC) and not fid.node.is_dir:
                return Rerror(ename="permission denied", tag=tag)
            fid.opened = True
            iounit = max(0, self.msize - IOHDRSZ)
            return Ropen(qid=fid.node.qid(), iounit=iounit, tag=tag)

        if isinstance(request, Tread):
            fid = self._fid(request.fid)
            if fid is None:
                return Rerror(ename="unknown fid", tag=tag)
            if not fid.opened:
                return Rerror(ename="fid not open", tag=tag)
            count = max(0, min(int(request.count), max(0, self.msize - IOHDRSZ)))
            offset = max(0, int(request.offset))
            if fid.node.is_dir:
                try:
                    data = _directory_slice(
                        fid.node.directory_bytes(), offset, count)
                except ValueError as exc:
                    return Rerror(ename=str(exc), tag=tag)
            else:
                data = (fid.node.data or b"")[offset:offset + count]
            return Rread(data=data, tag=tag)

        if isinstance(request, Tstat):
            fid = self._fid(request.fid)
            if fid is None:
                return Rerror(ename="unknown fid", tag=tag)
            return Rstat(stat=fid.node.dir(), tag=tag)

        if isinstance(request, Tclunk):
            if request.fid not in self.fids:
                return Rerror(ename="unknown fid", tag=tag)
            del self.fids[request.fid]
            return Rclunk(tag=tag)

        if isinstance(request, Tflush):
            return Rflush(tag=tag)

        if isinstance(request, (Tcreate, Twrite, Tremove, Twstat)):
            return self._readonly(request)

        return Rerror(ename="unsupported request", tag=tag)


class FileServer:
    """A small threaded, read-only 9P2000 server.

    ``root_for`` may return a different :class:`Node` for each attach; it
    receives the requested ``uname`` and ``aname``.  Without it, every
    attach sees ``root``.
    """

    def __init__(
        self,
        root: Node,
        host: str = "127.0.0.1",
        port: int = 564,
        msize: int = 8192,
        root_for: Optional[Callable[[str, str], Node]] = None,
    ) -> None:
        self.root = root
        self.host = host
        self.port = port
        self.msize = max(1024, int(msize))
        self.root_for = root_for or (lambda _uname, _aname: self.root)
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._closed = threading.Event()
        self._assign_qids(root, [1])

    @staticmethod
    def _assign_qids(node: Node, counter: list[int]) -> None:
        if node.qid_path <= 0:
            node.qid_path = counter[0]
            counter[0] += 1
        for child in node.children.values():
            FileServer._assign_qids(child, counter)

    def start(self) -> "FileServer":
        family = socket.AF_INET6 if ":" in self.host else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        sock.listen(16)
        self._sock = sock
        self.port = int(sock.getsockname()[1])
        self._thread = threading.Thread(target=self._accept_loop, name="py9p-server", daemon=True)
        self._thread.start()
        return self

    def _accept_loop(self) -> None:
        assert self._sock is not None
        self._sock.settimeout(0.5)
        while not self._closed.is_set():
            try:
                client, _addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(
                target=_Connection(self, client).run,
                name="py9p-client",
                daemon=True,
            ).start()

    def serve_forever(self) -> None:
        if self._thread is None:
            self.start()
        assert self._thread is not None
        self._thread.join()

    def stop(self) -> None:
        self._closed.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(timeout=2)

    def __enter__(self) -> "FileServer":
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.stop()
