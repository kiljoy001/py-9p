# py9p

Pythonic 9P2000 messages and client helpers backed by plan9port's C wire
codec. The Python API is intentionally small: dataclasses model the protocol,
`to_bytes()` uses the native codec, and `Client` gives scripts a synchronous
multiplexed request/response wrapper.

## Quick API

```python
from py9p import Tversion, Twalk, decode_message

wire = Tversion(msize=8192).to_bytes()
assert decode_message(wire) == Tversion(msize=8192)

walk = Twalk(fid=0, newfid=1, wname=("usr", "glenda", "notes"))
assert decode_message(walk.to_bytes()) == walk
```

Stats are first-class dataclasses too:

```python
from py9p import DMDIR, DMEXEC, DMREAD, Dir, Qid

entry = Dir(
    qid=Qid(type=0x80, vers=7, path=42),
    mode=int(DMDIR | DMREAD | DMEXEC),
    length=0,
    name="notes",
    uid="glenda",
    gid="glenda",
    muid="glenda",
)
assert Dir.from_bytes(entry.to_bytes()) == entry
```

For real transports, use the synchronous multiplexed client:

```python
from py9p import Client, OREAD

with Client.connect_tcp("127.0.0.1", 564) as c:
    c.negotiate()
    c.attach(fid=0, uname="glenda")
    c.walk(fid=0, newfid=1, path="usr/glenda/notes")
    c.open(fid=1, mode=int(OREAD))
    data = c.read(fid=1, count=4096)
    c.clunk(fid=1)
```

You can drop down a level whenever you need exact protocol control:

```python
from py9p import Rread, read_message, write_message

write_message(sock, Rread(tag=3, data=b"hello"))
msg = read_message(sock)
```

`Client.rpc()` manages tags by default. Pass `tag=...` only when you need a
specific protocol tag for a low-level probe.

## Serving files

`FileServer` is a small threaded, read-only 9P2000 server. Build a tree from
`Node` values and let it listen:

```python
from py9p import Client, FileServer, Node, OREAD

root = Node.directory("", [
    Node.directory("notes", [
        Node.file("todo", b"ship it\n"),
    ]),
])

with FileServer(root, host="127.0.0.1", port=5656) as server:
    with Client.connect_tcp("127.0.0.1", server.port) as c:
        c.negotiate()
        c.attach(fid=0, uname="glenda")
        c.walk(0, 1, "notes/todo")
        c.open(1, int(OREAD))
        assert c.read(1, 4096) == b"ship it\n"
```

Writes, creates, removes and wstats return `Rerror`; `Tauth` returns
"authentication not required". `root_for(uname, aname)` can return a different
`Node` for each attach, which is enough for per-user namespaces. Assign
`qid_path` yourself when a tree is rebuilt so clients see stable identities.

Directory reads always return whole stat entries, even when a request would
otherwise end in the middle of one; clients such as Inferno reject split
entries.

## Scope

The library targets 9P2000 message and stat encoding/decoding, a synchronous
multiplexed client, and a small read-only file server. It intentionally does
not implement auth helpers, authenticated exportfs, or 9P2000.u extensions.
Those belong in higher-level tools built on this protocol layer.

The native library is built from the vendored plan9port converters:
`convM2S`, `convS2M`, `convM2D`, and `convD2M`. py9p adds only a small C shim
with fixed-width structs so Python does not depend on plan9port's internal C
struct ABI.

## Development

```bash
(cd vendor && ./build.sh)
python -m pytest
```

The full local gate mirrors py-libtab's style:

```bash
./run-all-tests.sh
./run-all-tests.sh all
```

## Install

```bash
python -m pip install python-9p
```

The PyPI distribution name is `python-9p`; the import package is `py9p`.
