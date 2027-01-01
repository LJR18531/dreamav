"""测试用最小 Outlook .msg (OLE/CFBF) 构造器。

仅用于单元测试：生成包含主题/正文/HTML/发件人与附件流的合规复合文档，
供解析器与邮件监控测试读取。不进入产品运行路径。
"""
from __future__ import annotations

import struct

ENDOFCHAIN = 0xFFFFFFFE
FREESECT = 0xFFFFFFFF
FATSECT = 0xFFFFFFFD
NOSTREAM = 0xFFFFFFFF
SECTOR = 512
MINI = 64
CUTOFF = 4096


def _dir_entry(name: str, typ: int, *, left: int = NOSTREAM, right: int = NOSTREAM,
               child: int = NOSTREAM, start: int = ENDOFCHAIN, size: int = 0) -> bytes:
    raw = name.encode("utf-16-le") + b"\x00\x00"
    if len(raw) > 64:
        raise ValueError("directory entry name too long")
    buf = bytearray(128)
    buf[:len(raw)] = raw
    struct.pack_into("<H", buf, 64, len(raw))
    buf[66] = typ
    buf[67] = 1  # black
    struct.pack_into("<III", buf, 68, left, right, child)
    struct.pack_into("<I", buf, 116, start & 0xFFFFFFFF)
    struct.pack_into("<Q", buf, 120, size)
    return bytes(buf)


def _chain_values(fat: list[int], start: int) -> list[int]:
    out: list[int] = []
    seen: set[int] = set()
    cur = start
    while cur < 0xFFFFFFFA and cur not in seen:
        seen.add(cur)
        out.append(cur)
        cur = fat[cur]
    return out


def build_msg(properties: dict[str, bytes | str], attachments: list[tuple[str, bytes]] | None = None) -> bytes:
    """构造 .msg 字节。

    ``properties``：MAPI 属性名（如 ``"0037001F"``）到值；字符串按 Unicode 属性编码。
    ``attachments``：[(文件名, 原始字节), ...]。
    """
    streams: dict[tuple[str, ...], bytes] = {}
    for tag, value in properties.items():
        data = value.encode("utf-16-le") if isinstance(value, str) else bytes(value)
        if isinstance(value, str):
            data += b"\x00\x00"
        streams[("__substg1.0_" + tag.upper(),)] = data
    for idx, (name, payload) in enumerate(attachments or []):
        storage = f"__attach_version1.0_#{idx:08X}"
        streams[(storage, "__substg1.0_3707001F")] = name.encode("utf-16-le") + b"\x00\x00"
        streams[(storage, "__substg1.0_37010102")] = payload

    # 收集存储与子节点
    storage_paths: set[tuple[str, ...]] = {()}
    for path in streams:
        for depth in range(1, len(path)):
            storage_paths.add(path[:depth])
    children: dict[tuple[str, ...], list[tuple[str, ...]]] = {p: [] for p in storage_paths}
    for path in list(streams) + [p for p in storage_paths if p]:
        parent = path[:-1]
        children[parent].append(path)
    for parent in children:
        children[parent].sort(key=lambda p: (len(p[-1]), p[-1].upper()))

    nodes: list[dict] = []

    def alloc(path: tuple[str, ...]) -> int:
        sid = len(nodes)
        is_storage = path in storage_paths
        nodes.append({"path": path, "storage": is_storage, "left": NOSTREAM,
                      "right": NOSTREAM, "child": NOSTREAM, "start": ENDOFCHAIN,
                      "size": 0, "data": b""})
        if is_storage:
            kids = [alloc(kid) for kid in children.get(path, [])]
            if kids:
                nodes[sid]["child"] = kids[0]
                for a, b in zip(kids, kids[1:]):
                    nodes[a]["right"] = b
        else:
            nodes[sid]["data"] = streams[path]
        return sid

    # 根节点固定 SID 0
    nodes.append({"path": (), "storage": True, "left": NOSTREAM, "right": NOSTREAM,
                  "child": NOSTREAM, "start": ENDOFCHAIN, "size": 0, "data": b""})
    root_kids = [alloc(kid) for kid in children.get((), [])]
    if root_kids:
        nodes[0]["child"] = root_kids[0]
        for a, b in zip(root_kids, root_kids[1:]):
            nodes[a]["right"] = b

    # 分配流：< 4096 使用 MiniFAT / MiniStream；其余使用常规 FAT 扇区
    mini_stream = bytearray()
    mini_fat: list[int] = []
    regular_streams: list[int] = []
    for sid, node in enumerate(nodes):
        if node["storage"]:
            continue
        data = node["data"]
        node["size"] = len(data)
        if not data:
            node["start"] = ENDOFCHAIN
            continue
        if len(data) < CUTOFF:
            first = len(mini_fat)
            padded = data + b"\x00" * ((-len(data)) % MINI)
            count = len(padded) // MINI
            for i in range(count):
                mini_fat.append(first + i + 1 if i + 1 < count else ENDOFCHAIN)
            node["start"] = first
            mini_stream.extend(padded)
        else:
            regular_streams.append(sid)

    dir_sectors = max(1, (len(nodes) * 128 + SECTOR - 1) // SECTOR)
    minifat_bytes = b"".join(struct.pack("<I", v) for v in mini_fat)
    minifat_bytes += b"\xFF" * ((-len(minifat_bytes)) % SECTOR)
    minifat_sectors = len(minifat_bytes) // SECTOR
    mini_stream_bytes = bytes(mini_stream) + b"\x00" * ((-len(mini_stream)) % SECTOR)
    mini_stream_sectors = len(mini_stream_bytes) // SECTOR
    regular_counts: dict[int, int] = {}
    regular_sectors = 0
    for sid in regular_streams:
        count = (len(nodes[sid]["data"]) + SECTOR - 1) // SECTOR
        regular_counts[sid] = count
        regular_sectors += count

    fat_count = 1
    while True:
        total = fat_count + dir_sectors + minifat_sectors + mini_stream_sectors + regular_sectors
        needed = max(1, (total + 127) // 128)
        if needed <= fat_count:
            break
        fat_count = needed
    fat = [FREESECT] * (fat_count * 128)
    for i in range(fat_count):
        fat[i] = FATSECT

    cursor = fat_count
    dir_start = cursor
    for i in range(dir_sectors):
        fat[cursor + i] = cursor + i + 1 if i + 1 < dir_sectors else ENDOFCHAIN
    cursor += dir_sectors

    minifat_start = cursor if minifat_sectors else ENDOFCHAIN
    for i in range(minifat_sectors):
        fat[cursor + i] = cursor + i + 1 if i + 1 < minifat_sectors else ENDOFCHAIN
    cursor += minifat_sectors

    mini_start = cursor if mini_stream_sectors else ENDOFCHAIN
    for i in range(mini_stream_sectors):
        fat[cursor + i] = cursor + i + 1 if i + 1 < mini_stream_sectors else ENDOFCHAIN
    cursor += mini_stream_sectors

    for sid in regular_streams:
        count = regular_counts[sid]
        start = cursor
        nodes[sid]["start"] = start
        for i in range(count):
            fat[cursor + i] = cursor + i + 1 if i + 1 < count else ENDOFCHAIN
        cursor += count

    nodes[0]["start"] = mini_start
    nodes[0]["size"] = len(mini_stream_bytes)

    directory = bytearray()
    names = {
        (): "Root Entry",
    }
    for node in nodes:
        path = node["path"]
        name = names.get(path, path[-1] if path else "Root Entry")
        typ = 5 if not path else (1 if node["storage"] else 2)
        directory.extend(_dir_entry(name, typ, left=node["left"], right=node["right"],
                                    child=node["child"], start=node["start"], size=node["size"]))
    directory.extend(b"\x00" * (dir_sectors * SECTOR - len(directory)))

    header = bytearray(SECTOR)
    header[:8] = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"
    struct.pack_into("<HHHHHH", header, 24, 0x003E, 3, 0xFFFE, 9, 6, 0)
    struct.pack_into("<IIIIIIII", header, 40, 0, fat_count, dir_start, 0,
                     CUTOFF, minifat_start, minifat_sectors, ENDOFCHAIN)
    struct.pack_into("<I", header, 72, 0)
    for i in range(109):
        struct.pack_into("<I", header, 76 + i * 4, i if i < fat_count else FREESECT)

    fat_bytes = b"".join(struct.pack("<I", v) for v in fat)
    assert len(fat_bytes) == fat_count * SECTOR
    out = bytearray()
    out.extend(header)
    out.extend(fat_bytes)
    out.extend(directory)
    out.extend(minifat_bytes)
    out.extend(mini_stream_bytes)
    for sid in regular_streams:
        data = nodes[sid]["data"]
        out.extend(data)
        out.extend(b"\x00" * (regular_counts[sid] * SECTOR - len(data)))
    return bytes(out)