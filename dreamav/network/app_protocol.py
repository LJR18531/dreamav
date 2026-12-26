"""Bounded, passive decoders for contiguous application bytes."""
from __future__ import annotations

import ipaddress
import re
import struct
from urllib.parse import urlsplit


class ProtocolError(ValueError):
    pass


_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_TOKEN = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_HEADER_LIMIT = 16 * 1024
_STREAM_LIMIT = 96 * 1024
_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
          16: "TXT", 28: "AAAA", 33: "SRV", 39: "DNAME", 41: "OPT", 64: "SVCB", 65: "HTTPS"}


def domain(text: str) -> str:
    name = text.removesuffix(".").lower()
    if not (0 < len(name) <= 253 and all(_LABEL.fullmatch(label) for label in name.split("."))):
        raise ProtocolError("invalid hostname")
    return name


def authority(text: str) -> tuple[str, int | None]:
    if text.startswith("["):
        host, end, suffix = text[1:].partition("]")
        if not end or (suffix and not suffix.startswith(":")) or "%" in host:
            raise ProtocolError("invalid IPv6 authority")
        try:
            host = str(ipaddress.IPv6Address(host))
        except ValueError as exc:
            raise ProtocolError("invalid IPv6 authority") from exc
        separator, port = suffix[:1], suffix[1:]
    else:
        host, separator, port = text.partition(":")
        host = domain(host)
    if separator and (not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535):
        raise ProtocolError("invalid authority port")
    return host, int(port) if separator else None


def _authority_text(host: str, port: int | None) -> str:
    text = f"[{host}]" if ":" in host else host
    return f"{text}:{port}" if port is not None else text


def _http_target(text: str) -> None:
    if not text or any(not 33 <= ord(char) <= 126 or char in "\\#" for char in text):
        raise ProtocolError("invalid HTTP request target")


def _http_url(scheme: str, host: tuple[str, int | None], target: str) -> str:
    default_port = 443 if scheme == "https" else 80
    label, port = host
    return f"{scheme}://{_authority_text(label, None if port == default_port else port)}{target}"


def absolute_http_url(target: str) -> tuple[str, tuple[str, int | None], str]:
    _http_target(target)
    parsed = urlsplit(target)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ProtocolError("expected an absolute HTTP URL")
    host = authority(parsed.netloc)
    path = parsed.path or "/"
    if "?" in target:
        path += "?" + parsed.query
    return parsed.scheme, host, _http_url(parsed.scheme, host, path)


def _http_request(header: bytes) -> tuple[dict, int | None, bool]:
    first, *lines = header.split(b"\r\n")
    pieces = first.split(b" ")
    if (len(pieces) != 3 or not _TOKEN.fullmatch(pieces[0])
            or pieces[2] not in (b"HTTP/1.0", b"HTTP/1.1")):
        raise ProtocolError("not an HTTP/1 request")
    method, target, version = (part.decode("ascii") for part in pieces)
    _http_target(target)
    headers: dict[bytes, bytes] = {}
    unique = {b"host", b"content-length", b"transfer-encoding", b"upgrade"}
    for line in lines:
        key, sep, value = line.partition(b":")
        key = key.lower()
        if not sep or not _TOKEN.fullmatch(key) or any(byte < 32 and byte != 9 or byte == 127 for byte in value):
            raise ProtocolError("invalid HTTP header")
        if key in unique:
            if key in headers:
                raise ProtocolError("duplicate HTTP framing or authority header")
            headers[key] = value.strip(b" \t")
    if version == "HTTP/1.1" and b"host" not in headers:
        raise ProtocolError("missing HTTP Host")
    host = authority(headers[b"host"].decode("ascii")) if b"host" in headers else None
    port = None
    url = None
    if method == "CONNECT":
        effective = authority(target)
        if effective[1] is None or (host and host != effective):
            raise ProtocolError("invalid CONNECT authority")
        host = effective
    elif target.startswith("/") or (method == "OPTIONS" and target == "*"):
        if host and target != "*":
            url = _http_url("http", host, target)
    else:
        scheme, effective, url = absolute_http_url(target)
        default = 443 if scheme == "https" else 80
        if host and (host[0], host[1] or default) != (effective[0], effective[1] or default):
            raise ProtocolError("HTTP Host disagrees with absolute request target")
        host = effective
    length: int | None = 0
    if b"transfer-encoding" in headers:
        if b"content-length" in headers or headers[b"transfer-encoding"].lower() != b"chunked":
            raise ProtocolError("unsupported or ambiguous HTTP body framing")
        length = None
    elif b"content-length" in headers:
        raw = headers[b"content-length"]
        if not re.fullmatch(rb"[0-9]{1,12}", raw):
            raise ProtocolError("invalid Content-Length")
        length = int(raw)
    if host:
        host, port = host
    return ({"protocol": "http", "method": method, "host": host, "port": port,
             "request_target": target, "url": url}, length,
            method == "CONNECT" or b"upgrade" in headers)


def _dns_name(data: bytes, start: int) -> tuple[str, int]:
    i, end, wire_length = start, None, 1
    labels: list[str] = []
    ceiling = len(data)
    for _ in range(128):
        if i >= ceiling:
            break
        size = data[i]
        if not size:
            return ".".join(labels) or ".", i + 1 if end is None else end
        if size & 0xC0 == 0xC0:
            if i + 1 >= ceiling:
                break
            pointer = ((size & 0x3F) << 8) | data[i + 1]
            if not 12 <= pointer < i:
                break
            end = i + 2 if end is None else end
            ceiling, i = i, pointer
            continue
        wire_length += size + 1
        if size > 63 or wire_length > 255 or i + 1 + size > ceiling:
            break
        raw = data[i + 1:i + 1 + size].lower()
        labels.append("".join(chr(byte) if byte in b"abcdefghijklmnopqrstuvwxyz0123456789-_" else f"\\{byte:03d}"
                              for byte in raw))
        i += 1 + size
    raise ProtocolError("invalid DNS name")


def parse_dns(data: bytes) -> dict:
    if len(data) < 12:
        raise ProtocolError("short DNS message")
    ident, flags, qd, an, ns, ar = struct.unpack_from("!6H", data)
    if qd > 32 or an + ns + ar > 128:
        raise ProtocolError("DNS record limit")
    i = 12
    questions = []
    for _ in range(qd):
        name, i = _dns_name(data, i)
        if i + 4 > len(data):
            raise ProtocolError("short DNS question")
        kind, klass = struct.unpack_from("!HH", data, i)
        i += 4
        questions.append({"name": name, "type": _TYPES.get(kind, kind), "class": klass})
    sections: dict[str, list] = {}
    opt_ttl = None
    for section, count in (("answers", an), ("authority", ns), ("additional", ar)):
        records = []
        for _ in range(count):
            name, i = _dns_name(data, i)
            if i + 10 > len(data):
                raise ProtocolError("short DNS resource record")
            kind, klass, ttl, size = struct.unpack_from("!HHIH", data, i)
            i += 10
            end = i + size
            if end > len(data):
                raise ProtocolError("truncated DNS resource data")
            record = {"name": name, "type": _TYPES.get(kind, kind), "class": klass, "ttl": ttl}
            if kind == 41:
                if section != "additional" or name != "." or opt_ttl is not None:
                    raise ProtocolError("invalid DNS OPT record")
                opt_ttl = ttl
                record = {"type": "OPT", "udp_size": klass, "dnssec_ok": bool(ttl & 0x8000)}
            elif klass == 1 and kind in (1, 28):
                if size != (4 if kind == 1 else 16):
                    raise ProtocolError("invalid DNS address length")
                record["value"] = str(ipaddress.ip_address(data[i:end]))
            elif klass == 1 and kind in (2, 5, 12, 15, 33, 39):
                prefix = 2 if kind == 15 else 6 if kind == 33 else 0
                if size <= prefix:
                    raise ProtocolError("short DNS target")
                record["value"], after = _dns_name(data, i + prefix)
                if after != end:
                    raise ProtocolError("invalid DNS target length")
                if kind == 15:
                    record["preference"] = struct.unpack_from("!H", data, i)[0]
                elif kind == 33:
                    record["priority"], record["weight"], record["port"] = struct.unpack_from("!HHH", data, i)
            records.append(record)
            i = end
        sections[section] = records
    if i != len(data):
        raise ProtocolError("trailing bytes in DNS message")
    return {"protocol": "dns", "id": ident, "response": bool(flags & 0x8000),
            "opcode": (flags >> 11) & 15, "rcode": (flags & 15) | ((opt_ttl or 0) >> 24 << 4),
            "truncated": bool(flags & 0x0200), "authoritative": bool(flags & 0x0400),
            "recursive_available": bool(flags & 0x0080), "questions": questions, **sections}


class _Vector:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.i = 0

    def take(self, size: int) -> bytes:
        end = self.i + size
        if end > len(self.data):
            raise ProtocolError("truncated ClientHello vector")
        value = self.data[self.i:end]
        self.i = end
        return value

    def integer(self, size: int) -> int:
        return int.from_bytes(self.take(size), "big")

    def vector(self, width: int) -> bytes:
        return self.take(self.integer(width))

    def __bool__(self) -> bool:
        return self.i < len(self.data)


def _tls_hello(data: bytes) -> dict:
    body = _Vector(data)
    legacy_version = body.take(2)
    if legacy_version[0] != 3:
        raise ProtocolError("invalid TLS legacy version")
    body.take(32)
    session, suites, compression = body.vector(1), body.vector(2), body.vector(1)
    if len(session) > 32 or len(suites) < 2 or len(suites) % 2 or not compression:
        raise ProtocolError("invalid ClientHello header")
    extensions = _Vector(body.vector(2)) if body else _Vector(b"")
    if body:
        raise ProtocolError("trailing ClientHello bytes")
    seen = set()
    sni = None
    versions: list[str] = []
    groups: list[str] = []
    key_share_groups: list[str] = []
    alpn: list[str] = []
    optional_extension_errors: list[str] = []
    group_names = {
        0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1",
        0x001D: "x25519", 0x001E: "x448",
        0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096",
        0x11EC: "x25519_mlkem768", 0x6399: "x25519kyber768draft00",
    }
    pq_group_names = {"x25519_mlkem768", "x25519kyber768draft00"}
    version_names = {0x0304: "tls1.3", 0x0303: "tls1.2", 0x0302: "tls1.1", 0x0301: "tls1.0"}

    def group_name(value: int) -> str:
        return group_names.get(value, f"0x{value:04x}")

    def is_grease(value: int) -> bool:
        return (value & 0x0F0F) == 0x0A0A

    def u16_vector(payload: bytes, limit: int = 64) -> list[int]:
        if len(payload) < 4:
            raise ProtocolError("short TLS u16 vector")
        inner = _Vector(payload)
        raw = inner.vector(2)
        if inner or not raw or len(raw) % 2:
            raise ProtocolError("invalid TLS u16 vector")
        values = [int.from_bytes(raw[i:i + 2], "big") for i in range(0, len(raw), 2)]
        if len(values) > limit:
            raise ProtocolError("TLS u16 vector limit")
        return values

    while extensions:
        kind, payload = extensions.integer(2), _Vector(extensions.vector(2))
        if kind in seen:
            raise ProtocolError("duplicate TLS extension")
        seen.add(kind)
        if kind == 0:
            names = _Vector(payload.vector(2))
            if payload or not names:
                raise ProtocolError("invalid TLS server name list")
            if names.integer(1) != 0:
                raise ProtocolError("unsupported TLS server name type")
            sni = domain(names.vector(2).decode("ascii"))
            if names or sni.replace(".", "").isdigit():
                raise ProtocolError("invalid TLS hostname")
            continue
        if kind not in (10, 16, 43, 51):
            continue
        try:
            if kind == 10:
                values = u16_vector(payload.data)
                groups = [group_name(value) for value in values if not is_grease(value)]
            elif kind == 43:
                if len(payload.data) < 3:
                    raise ProtocolError("short supported_versions")
                raw_versions = _Vector(payload.data)
                inner_versions = _Vector(raw_versions.vector(1))
                if raw_versions or not inner_versions.data or len(inner_versions.data) % 2:
                    raise ProtocolError("invalid supported_versions")
                versions = []
                while inner_versions:
                    value = inner_versions.integer(2)
                    if not is_grease(value):
                        versions.append(version_names.get(value, f"0x{value:04x}"))
                if len(versions) > 32:
                    raise ProtocolError("supported_versions limit")
            elif kind == 16:
                if len(payload.data) < 3:
                    raise ProtocolError("short alpn")
                outer_alpn = _Vector(payload.data)
                inner_alpn = _Vector(outer_alpn.vector(2))
                if outer_alpn or not inner_alpn:
                    raise ProtocolError("invalid alpn vector")
                protocols = []
                while inner_alpn:
                    raw_protocol = inner_alpn.vector(1)
                    if not raw_protocol or len(raw_protocol) > 32 or len(protocols) >= 16:
                        raise ProtocolError("invalid alpn protocol")
                    if all(32 <= byte < 127 for byte in raw_protocol):
                        protocols.append(raw_protocol.decode("ascii"))
                    else:
                        protocols.append("hex:" + raw_protocol.hex()[:32])
                alpn = protocols
            elif kind == 51:
                if len(payload.data) < 4:
                    raise ProtocolError("short key_share")
                outer_share = _Vector(payload.data)
                share_entries = _Vector(outer_share.vector(2))
                if outer_share or not share_entries:
                    raise ProtocolError("invalid key_share vector")
                shares = []
                while share_entries:
                    if len(shares) >= 32:
                        raise ProtocolError("key_share limit")
                    group = share_entries.integer(2)
                    key_exchange = share_entries.vector(2)
                    if not key_exchange:
                        raise ProtocolError("empty key_share entry")
                    if not is_grease(group):
                        shares.append(group_name(group))
                key_share_groups = shares
        except ProtocolError:
            # 可选扩展字段畸形时仍保留 SNI 与 ECH 的基础观测，并明确标记。
            optional_extension_errors.append(f"0x{kind:04x}")
            if kind == 10:
                groups = []
            elif kind == 16:
                alpn = []
            elif kind == 43:
                versions = []
            elif kind == 51:
                key_share_groups = []
    ech = 0xFE0D in seen
    return {"protocol": "tls", "sni": None if ech else sni,
            "outer_sni": sni if ech else None, "ech_offered": ech,
            "legacy_version": f"0x{int.from_bytes(legacy_version, 'big'):04x}",
            "supported_versions": versions, "supported_groups": groups,
            "key_share_groups": key_share_groups, "alpn": alpn,
            "pq_hybrid_offered": any(group in pq_group_names for group in
                                     (groups + key_share_groups)),
            "optional_extension_errors": optional_extension_errors}


class ApplicationStream:
    def __init__(self, mode: str = "detect") -> None:
        self.mode = mode
        self.buffer = bytearray()
        self.hello = bytearray()
        self.state = "header"
        self.remaining = 0
        self.terminal = False

    def stop(self) -> None:
        self.terminal = True
        self.buffer.clear()
        self.hello.clear()

    @property
    def partial(self) -> bool:
        return bool(self.buffer or self.hello or self.state != "header") and not self.terminal

    def feed(self, data: bytes):
        if self.terminal:
            return
        if len(self.buffer) + len(data) > _STREAM_LIMIT:
            raise ProtocolError("application buffer limit")
        self.buffer.extend(data)
        if self.mode == "detect" and self.buffer:
            first = self.buffer[0]
            if first == 22:
                self.mode = "tls"
            elif 65 <= first <= 90:
                self.mode = "http"
            else:
                self.stop()
                return
        while self.buffer and not self.terminal:
            if self.mode == "dns":
                if len(self.buffer) < 2:
                    return
                length = int.from_bytes(self.buffer[:2], "big")
                if length < 12:
                    raise ProtocolError("invalid DNS/TCP length")
                if len(self.buffer) < 2 + length:
                    return
                result = parse_dns(bytes(self.buffer[2:2 + length]))
                del self.buffer[:2 + length]
                yield result
            elif self.mode == "tls":
                if len(self.buffer) < 5:
                    return
                length = int.from_bytes(self.buffer[3:5], "big")
                if self.buffer[0] != 22 or self.buffer[1] != 3 or not 1 <= length <= 16384:
                    raise ProtocolError("invalid TLS handshake record")
                if len(self.buffer) < 5 + length:
                    return
                self.hello.extend(self.buffer[5:5 + length])
                del self.buffer[:5 + length]
                if len(self.hello) >= 4:
                    size = int.from_bytes(self.hello[1:4], "big")
                    if self.hello[0] != 1 or not 41 <= size <= 65535:
                        raise ProtocolError("invalid TLS ClientHello length or type")
                    if len(self.hello) >= size + 4:
                        result = _tls_hello(bytes(self.hello[4:4 + size]))
                        self.stop()
                        yield result
            else:
                yield from self._http()
                return

    def _http(self):
        while self.buffer and not self.terminal:
            if self.state in ("body", "chunk-data"):
                size = min(self.remaining, len(self.buffer))
                del self.buffer[:size]
                self.remaining -= size
                if self.remaining:
                    return
                self.state = "header" if self.state == "body" else "chunk-end"
            elif self.state == "chunk-end":
                if len(self.buffer) < 2:
                    return
                if self.buffer[:2] != b"\r\n":
                    raise ProtocolError("invalid HTTP chunk terminator")
                del self.buffer[:2]
                self.state = "chunk-size"
            elif self.state == "chunk-size":
                end = self.buffer.find(b"\r\n")
                if end == -1 and len(self.buffer) <= 1024 + len(b"\r\n") - 1:
                    return
                if not 0 <= end <= 1024:
                    raise ProtocolError("HTTP chunk line limit")
                raw = bytes(self.buffer[:end]).split(b";", 1)[0]
                if not re.fullmatch(rb"[0-9A-Fa-f]{1,8}", raw):
                    raise ProtocolError("invalid HTTP chunk size")
                del self.buffer[:end + 2]
                self.remaining = int(raw, 16)
                self.state = "chunk-data" if self.remaining else "trailers"
            elif self.state == "trailers" and self.buffer.startswith(b"\r\n"):
                del self.buffer[:2]
                self.state = "header"
            else:
                end = self.buffer.find(b"\r\n\r\n")
                if end == -1 and len(self.buffer) <= _HEADER_LIMIT + len(b"\r\n\r\n") - 1:
                    return
                if not 0 <= end <= _HEADER_LIMIT:
                    raise ProtocolError("HTTP header limit")
                header = bytes(self.buffer[:end])
                del self.buffer[:end + 4]
                if self.state == "trailers":
                    if any(not _TOKEN.fullmatch(line.partition(b":")[0]) or b":" not in line
                           for line in header.split(b"\r\n")):
                        raise ProtocolError("invalid HTTP trailers")
                    self.state = "header"
                    continue
                result, length, tunnel = _http_request(header)
                if tunnel:
                    self.stop()
                elif length is None:
                    self.state = "chunk-size"
                elif length:
                    self.remaining = length
                    self.state = "body"
                yield result
