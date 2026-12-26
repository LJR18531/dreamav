"""在线漏洞驱动名单（SHA-256）的离线测试。

测试不联网：ZIP/XML 都是按 Microsoft ``DriverPolicy_Enforced.xml`` 的真实结构
裁剪出来的 fixture；``fetch`` 用 monkeypatch 替换 ``urlopen``；``update`` 注入
假 fetcher。所有落盘都写到临时目录，不碰仓库里的 ``data/guard``。
"""

from __future__ import annotations

import io
import gzip
import json
import shutil
import tempfile
import time
import urllib.error
import zipfile
from collections.abc import Iterator
from pathlib import Path

import pytest

import dreamav.guard.driver_blocklist as blocklist
from dreamav.guard.driver_blocklist import (
    DEFAULT_PATH,
    DEFAULT_URL,
    LOLDRIVERS_URL,
    MAX_HASHES,
    SOURCES,
    USER_AGENT,
    fetch,
    hashes,
    load,
    names,
    parse_blocklist_xml,
    parse_blocklist_zip,
    parse_loldrivers_json,
    update,
    update_all,
)

# SHA-256 用真实样本前缀 + 补零，避免手写哈希掩码错误。
SHA_A = "3bc0cec99dce687304dad8f7a6daf772e695cbd0169d346d03ae12500361a1e8"
SHA_B = "94f7575a6bb378d0cf85b3dc65941c95415e7a80"  # 40 位 SHA-1，应被丢弃
SHA_C = "a" * 64
SHA_D = "b" * 64
SHA_E = "c" * 64
SHA_F = "d" * 64
SHA_G = "e" * 64

# 与真实 DriverPolicy_Enforced.xml 一致：SiPolicy 默认命名空间 + Deny 元素。
# 覆盖：SHA-1 丢弃、SHA-256 大写归一、同哈希不同名去重、同哈希同名去重、
# 非 .sys 名字、非法十六进制。
FIXTURE_XML = (
    '<?xml version="1.0" encoding="utf-8"?>\r\n'
    '<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy" PolicyType="Base Policy">\r\n'
    "  <FileRules>\r\n"
    f'    <Deny ID="ID_DENY_A" FriendlyName="Agent64\\05f052_4045ae Hash Sha256"'
    f' Hash="{SHA_A.upper()}"/>\r\n'
    f'    <Deny ID="ID_DENY_B" FriendlyName="ASIO32.sys Hash Sha1" Hash="{SHA_B}"/>\r\n'
    f'    <Deny ID="ID_DENY_C" FriendlyName="asio32.sys Hash Page Sha256" Hash="{SHA_A}"/>\r\n'
    f'    <Deny ID="ID_DENY_D" FriendlyName="ASIO64.sys Hash Sha256" Hash="{SHA_C}"/>\r\n'
    f'    <Deny ID="ID_DENY_E" FriendlyName="ASIO64.sys Hash Sha256" Hash="{SHA_C}"/>\r\n'
    f'    <Deny ID="ID_DENY_F" FriendlyName="Vulnerable.sys Hash Sha256" Hash="{SHA_D}"/>\r\n'
    f'    <Deny ID="ID_DENY_G" FriendlyName="Weird.sys Hash Sha256" Hash="{"g" * 64}"/>\r\n'
    "  </FileRules>\r\n"
    "  <Signers>\r\n"
    "    <Signer ID=\"ID_SIGNER_A\" Name=\"Microsoft\">\r\n"
    "      <CertRoot Type=\"TBS\" Value=\"deadbeef\"/>\r\n"
    "    </Signer>\r\n"
    "  </Signers>\r\n"
    "</SiPolicy>\r\n"
).encode("utf-8")

EXPECTED = [
    {"name": "asio32.sys", "sha256": SHA_A},
    {"name": "asio64.sys", "sha256": SHA_C},
    {"name": "vulnerable.sys", "sha256": SHA_D},
]

# 旧格式 XML 里的哈希只用于验证 ZIP 成员选择，不应该出现在结果里。
LEGACY_XML = (
    '<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy">'
    f'<Deny FriendlyName="legacy.sys Hash Sha256" Hash="{SHA_E}"/>'
    "</SiPolicy>"
).encode("utf-8")


def _make_zip(xml_bytes: bytes = FIXTURE_XML) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(
            "VulnerableDriverBlockList/DriverPolicy_Enforced_LegacyFormat.xml",
            LEGACY_XML,
        )
        archive.writestr("VulnerableDriverBlockList/DriverPolicy_Enforced.xml", xml_bytes)
    return buffer.getvalue()


def _write_doc(path: Path, document: object) -> Path:
    path.write_text(json.dumps(document, ensure_ascii=False), encoding="utf-8")
    return path


def _valid_doc() -> dict:
    return {
        "version": 1,
        "source": "https://example.invalid/list",
        "updated_at": 1700000000,
        "count": 1,
        "hashes": [{"name": "asio32.sys", "sha256": SHA_A}],
    }


class _FakeResponse:
    """urlopen 的最小上下文管理器实现。"""

    def __init__(self, payload: bytes) -> None:
        self._payload = payload
        self._offset = 0
        self.closed = False
        self.headers: dict[str, str] = {}

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            size = len(self._payload) - self._offset
        chunk = self._payload[self._offset:self._offset + size]
        self._offset += len(chunk)
        return chunk

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *exc_info: object) -> bool:
        self.closed = True
        return False


@pytest.fixture()
def workdir() -> Iterator[Path]:
    """独立临时目录，用例结束自动删除。

    不使用 pytest 的 ``tmp_path``：本机 %TEMP% 下遗留的 ``pytest-current``
    符号链接无法访问，pytest 9 在 session 收尾清理 tmp_path 工厂时会抛
    ``PermissionError``（与测试本身无关）。自己建目录可让这个测试文件在
    任何临时目录状态下独立跑通。
    """
    path = Path(tempfile.mkdtemp(prefix="dreamav-blocklist-"))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


# ---------------------------------------------------------------- 常量与解析
def test_defaults_match_spec() -> None:
    assert DEFAULT_URL == "https://aka.ms/VulnerableDriverBlockList"
    assert MAX_HASHES == 65536  # 与内核分页池硬上限保持一致；不静默截断
    assert USER_AGENT == "DreamAV-blocklist/0.35"
    normalized = str(DEFAULT_PATH).replace("\\", "/")
    assert normalized.endswith("data/guard/vulnerable_drivers.json")


def test_parse_xml_keeps_only_sha256_and_normalizes_case() -> None:
    entries = parse_blocklist_xml(FIXTURE_XML)
    assert entries == EXPECTED
    assert all(len(item["sha256"]) == 64 for item in entries)
    assert all(item["sha256"] == item["sha256"].lower() for item in entries)
    # SHA-1（40 位）与 64 位非十六进制都被丢弃。
    assert SHA_B not in {item["sha256"] for item in entries}
    assert "g" * 64 not in {item["sha256"] for item in entries}


def test_parse_xml_dedupes_by_sha256_and_prefers_sys_name() -> None:
    # SHA_A 同时以 "Agent64\..." 和 "asio32.sys" 出现：保留 .sys 基名。
    a_entries = [item for item in parse_blocklist_xml(FIXTURE_XML)
                 if item["sha256"] == SHA_A]
    assert a_entries == [{"name": "asio32.sys", "sha256": SHA_A}]
    # SHA_C 出现两次且名字相同：只保留一条。
    c_entries = [item for item in parse_blocklist_xml(FIXTURE_XML)
                 if item["sha256"] == SHA_C]
    assert c_entries == [{"name": "asio64.sys", "sha256": SHA_C}]


def test_parse_xml_is_deterministic_and_sorted_by_hash() -> None:
    first = parse_blocklist_xml(FIXTURE_XML)
    second = parse_blocklist_xml(FIXTURE_XML)
    assert first == second
    assert [item["sha256"] for item in first] == sorted(item["sha256"] for item in first)


def test_parse_xml_handles_utf8_bom_and_utf16() -> None:
    assert parse_blocklist_xml(b"\xef\xbb\xbf" + FIXTURE_XML) == EXPECTED
    text = FIXTURE_XML.decode("utf-8").replace('encoding="utf-8"', 'encoding="utf-16"')
    utf16 = text.encode("utf-16")
    assert parse_blocklist_xml(utf16) == EXPECTED


def test_parse_xml_rejects_empty_and_malformed() -> None:
    with pytest.raises(ValueError):
        parse_blocklist_xml(b"")
    with pytest.raises(ValueError):
        parse_blocklist_xml(b"<SiPolicy><FileRules><Deny")


def test_parse_zip_prefers_enforced_xml_over_legacy() -> None:
    entries = parse_blocklist_zip(_make_zip())
    assert entries == EXPECTED
    assert SHA_E not in {item["sha256"] for item in entries}


def test_parse_zip_accepts_direct_xml_with_bom() -> None:
    assert parse_blocklist_zip(FIXTURE_XML) == EXPECTED
    assert parse_blocklist_zip(b"\xef\xbb\xbf" + FIXTURE_XML) == EXPECTED
    text = FIXTURE_XML.decode("utf-8").replace('encoding="utf-8"', 'encoding="utf-16"')
    assert parse_blocklist_zip(text.encode("utf-16")) == EXPECTED


def test_parse_zip_rejects_unknown_and_broken_data() -> None:
    with pytest.raises(ValueError):
        parse_blocklist_zip(b"")
    with pytest.raises(ValueError):
        parse_blocklist_zip(b"this is not a blocklist")
    with pytest.raises(ValueError):
        parse_blocklist_zip(b"PK\x03\x04broken zip bytes")


def test_parse_zip_without_xml_member_is_rejected() -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("readme.txt", b"no xml here")
    with pytest.raises(ValueError):
        parse_blocklist_zip(buffer.getvalue())


LOL_FIXTURE = json.dumps([
    {"Id": "driver-1", "KnownVulnerableSamples": [
        {"SHA256": SHA_A.upper(), "SHA1": "0" * 40,
         "ResearchEvidence": {"OriginalFilename": "Agent64\\sample.bin"}},
        {"SHA256": SHA_B, "ResearchEvidence": {"OriginalFilename": "bad.sys"}},
        {"SHA256": "f" * 64, "ResearchEvidence": {"OriginalFilename": "fake.sys"},
         "Authentihash": {"SHA256": SHA_E}},
    ]},
    {"Id": "driver-2", "KnownVulnerableSamples": [
        {"SHA256": SHA_C, "ResearchEvidence": {"OriginalFilename": "ASIO64.SYS"}},
        {"SHA256": SHA_C, "ResearchEvidence": {"OriginalFilename": "Agent64\\thing"}},
        {"SHA256": SHA_F, "ResearchEvidence": {"OriginalFilename": "LOLDriver.sys"}},
    ]},
]).encode("utf-8")


def test_parse_loldrivers_json_extracts_sample_sha256_and_names() -> None:
    entries = parse_loldrivers_json(LOL_FIXTURE)
    by_hash = {row["sha256"]: row["name"] for row in entries}
    assert set(by_hash) == {SHA_A, SHA_C, SHA_F, "f" * 64}
    assert by_hash[SHA_A] == "Agent64"  # 非 .sys 名字保留
    assert by_hash[SHA_C] == "asio64.sys"  # .sys 小写并优先于非 .sys 名称
    assert by_hash[SHA_F] == "loldriver.sys"
    # SHA-1 样本、Authentihash 派生值都不进入名单。
    assert SHA_B not in by_hash and SHA_E not in by_hash
    assert [row["sha256"] for row in entries] == sorted(row["sha256"] for row in entries)


def test_parse_loldrivers_json_rejects_bad_shapes() -> None:
    for payload in (b"", b"{not json", b"[]", b'{"drivers": [1, 2]}'):
        with pytest.raises(ValueError):
            parse_loldrivers_json(payload)
    wrapped = json.dumps({"drivers": json.loads(LOL_FIXTURE)}).encode("utf-8")
    assert len(parse_loldrivers_json(wrapped)) == 4


# ---------------------------------------------------------------- fetch
def test_fetch_uses_user_agent_and_returns_bytes(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[object, float | None]] = []
    payload = b"PK\x03\x04fake-zip-bytes"

    def fake_urlopen(request: object, timeout: float | None = None) -> _FakeResponse:
        calls.append((request, timeout))
        return _FakeResponse(payload)

    monkeypatch.setattr(blocklist.urllib.request, "urlopen", fake_urlopen)
    data = fetch("https://example.invalid/list", timeout=12)
    assert data == payload
    assert len(calls) == 1
    request, timeout = calls[0]
    assert request.full_url == "https://example.invalid/list"  # type: ignore[attr-defined]
    assert request.get_header("User-agent") == USER_AGENT  # type: ignore[attr-defined]
    assert timeout == 12.0


def test_fetch_wraps_url_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_urlopen(request: object, timeout: float | None = None) -> _FakeResponse:
        raise urllib.error.URLError("name resolution failed")

    monkeypatch.setattr(blocklist.urllib.request, "urlopen", fake_urlopen)
    with pytest.raises(RuntimeError, match="下载名单失败"):
        fetch()


def test_fetch_rejects_empty_response(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        blocklist.urllib.request, "urlopen",
        lambda request, timeout=None: _FakeResponse(b""),
    )
    with pytest.raises(RuntimeError, match="响应为空"):
        fetch()


def test_fetch_wraps_http_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_urlopen(request: object, timeout: float | None = None) -> _FakeResponse:
        raise urllib.error.HTTPError(
            "https://example.invalid/list", 403, "Forbidden", None, None)

    monkeypatch.setattr(blocklist.urllib.request, "urlopen", fake_urlopen)
    with pytest.raises(RuntimeError, match="HTTP 403"):
        fetch()


def test_fetch_decompresses_gzip_response(monkeypatch: pytest.MonkeyPatch) -> None:
    raw = b"PK\x03\x04fake-zipped-payload"
    compressed = gzip.compress(raw)

    class Response(_FakeResponse):
        def __init__(self, payload: bytes) -> None:
            super().__init__(payload)
            self.headers = {"Content-Encoding": "gzip"}

    monkeypatch.setattr(
        blocklist.urllib.request, "urlopen",
        lambda request, timeout=None: Response(compressed),
    )
    assert fetch("https://example.invalid/list") == raw


# ---------------------------------------------------------------- update
def test_update_writes_document_atomically(workdir: Path) -> None:
    target = workdir / "guard" / "vulnerable_drivers.json"
    seen_urls: list[str] = []

    def fake_fetcher(url: str) -> bytes:
        seen_urls.append(url)
        return _make_zip()

    result = update(url="https://example.invalid/vdb", path=target, fetcher=fake_fetcher)

    assert result["ok"] is True
    assert result["count"] == len(EXPECTED)
    assert result["source"] == "https://example.invalid/vdb"
    assert result["path"] == str(target)
    assert isinstance(result["updated_at"], int)
    assert seen_urls == ["https://example.invalid/vdb"]
    assert target.is_file()

    document = json.loads(target.read_text(encoding="utf-8"))
    assert document["version"] == 1
    assert document["source"] == "https://example.invalid/vdb"
    assert document["updated_at"] == result["updated_at"]
    assert document["count"] == len(EXPECTED)
    assert document["hashes"] == EXPECTED
    assert abs(document["updated_at"] - int(time.time())) < 30

    # 原子写不应留下临时文件。
    assert [entry.name for entry in target.parent.iterdir()] == [target.name]
    assert load(target)["hashes"] == EXPECTED


def test_update_accepts_xml_text_from_fetcher(workdir: Path) -> None:
    target = workdir / "vulnerable_drivers.json"
    result = update(path=target, fetcher=lambda url: FIXTURE_XML.decode("utf-8"))
    assert result["ok"] is True
    assert load(target)["count"] == len(EXPECTED)


def test_update_failure_does_not_create_file(workdir: Path) -> None:
    target = workdir / "vulnerable_drivers.json"

    def failing_fetcher(url: str) -> bytes:
        raise RuntimeError("network down")

    result = update(path=target, fetcher=failing_fetcher)

    assert result["ok"] is False
    assert result["count"] == 0
    assert "network down" in result["error"]
    assert not target.exists()
    assert list(workdir.iterdir()) == []


def test_update_bad_payload_keeps_existing_file(workdir: Path) -> None:
    target = workdir / "vulnerable_drivers.json"
    old_bytes = b'{"old": true}\n'
    target.write_bytes(old_bytes)

    result = update(path=target, fetcher=lambda url: b"not a zip")

    assert result["ok"] is False
    assert "无法识别" in result["error"]
    assert target.read_bytes() == old_bytes
    assert [entry.name for entry in workdir.iterdir()] == [target.name]


def test_update_write_failure_leaves_no_temp_file(workdir: Path) -> None:
    target = workdir / "vulnerable_drivers.json"
    target.mkdir()  # 目标被目录占位，os.replace 必然失败。

    result = update(path=target, fetcher=lambda url: _make_zip())

    assert result["ok"] is False
    assert target.is_dir()
    leftovers = [entry.name for entry in workdir.iterdir()]
    assert leftovers == [target.name]


def test_sources_include_microsoft_and_loldrivers() -> None:
    assert [item["id"] for item in SOURCES] == ["microsoft", "loldrivers"]
    assert SOURCES[0]["url"] == DEFAULT_URL
    assert SOURCES[1]["url"] == LOLDRIVERS_URL


def test_update_all_merges_sources_and_records_origins(workdir: Path) -> None:
    target = workdir / "guard" / "vulnerable_drivers.json"
    seen: list[str] = []

    def fetcher(url: str) -> bytes:
        seen.append(url)
        return _make_zip() if url == DEFAULT_URL else LOL_FIXTURE

    result = update_all(path=target, fetcher=fetcher)
    assert result["ok"] is True
    assert seen == [DEFAULT_URL, LOLDRIVERS_URL]
    assert result["source"] == "microsoft+loldrivers"
    # Microsoft: A,C,D；LOLDrivers: A,C,F，"f"*64。并集 A,C,D,F，"f"*64。
    assert result["count"] == 5
    assert result["multi_source"] == 2
    meta = {item["id"]: item for item in result["sources"]}
    assert meta["microsoft"]["count"] == 3
    assert meta["microsoft"]["unique"] == 1  # D
    assert meta["microsoft"]["overlap"] == 2  # A,C
    assert meta["loldrivers"]["count"] == 4
    assert meta["loldrivers"]["unique"] == 2  # F, f*64
    document = load(target)
    assert document["count"] == 5
    assert [item["id"] for item in document["sources"]] == ["microsoft", "loldrivers"]
    rows = {row["sha256"]: row for row in document["hashes"]}
    assert rows[SHA_A]["sources"] == ["loldrivers", "microsoft"]
    assert rows[SHA_F]["sources"] == ["loldrivers"]
    assert len(hashes(target)) == 5


def test_update_all_requires_every_source_and_keeps_old_cache(workdir: Path) -> None:
    target = workdir / "vulnerable_drivers.json"
    old = b'{"old": true}\n'
    target.write_bytes(old)

    def fetcher(url: str) -> bytes:
        if url == LOLDRIVERS_URL:
            raise RuntimeError("loldrivers down")
        return _make_zip()

    result = update_all(path=target, fetcher=fetcher)
    assert result["ok"] is False
    assert "loldrivers" in result["error"]
    assert target.read_bytes() == old
    assert [entry.name for entry in workdir.iterdir()] == [target.name]


def test_update_all_can_select_one_source(workdir: Path) -> None:
    target = workdir / "list.json"
    result = update_all(
        path=target, fetcher=lambda url: LOL_FIXTURE,
        sources=[SOURCES[1]],
    )
    assert result["ok"] is True
    assert result["source"] == "loldrivers"
    assert result["count"] == 4


# ---------------------------------------------------------------- load
def test_load_returns_validated_document(workdir: Path) -> None:
    document = _valid_doc()
    document["hashes"][0]["sha256"] = SHA_A.upper()  # 大写哈希应被归一化
    target = _write_doc(workdir / "list.json", document)

    loaded = load(target)

    assert loaded["version"] == 1
    assert loaded["source"] == document["source"]
    assert loaded["updated_at"] == document["updated_at"]
    assert loaded["count"] == 1
    assert loaded["hashes"] == [{"name": "asio32.sys", "sha256": SHA_A}]


def test_load_accepts_utf8_bom(workdir: Path) -> None:
    target = workdir / "list.json"
    target.write_text("\ufeff" + json.dumps(_valid_doc()), encoding="utf-8")
    assert load(target)["version"] == 1


def test_load_missing_file_returns_error_without_raising(workdir: Path) -> None:
    loaded = load(workdir / "missing.json")
    assert loaded["version"] == 0
    assert loaded["count"] == 0
    assert loaded["hashes"] == []
    assert loaded["error"]


def test_load_corrupt_json_returns_error_without_raising(workdir: Path) -> None:
    target = workdir / "list.json"
    target.write_text("{not valid json", encoding="utf-8")
    loaded = load(target)
    assert loaded["version"] == 0
    assert loaded["hashes"] == []
    assert loaded["error"]


@pytest.mark.parametrize(
    "document",
    [
        pytest.param([1, 2, 3], id="root-list"),
        pytest.param("not a document", id="root-string"),
        pytest.param({"version": 2, "count": 0, "hashes": []}, id="wrong-version"),
        pytest.param({"version": 1, "count": 0, "hashes": "nope"}, id="hashes-not-list"),
        pytest.param(
            {"version": 1, "count": 2, "hashes": [{"name": "a.sys", "sha256": SHA_A}]},
            id="count-mismatch"),
        pytest.param(
            {"version": 1, "count": 1,
             "hashes": [{"name": "a.sys", "sha256": "a" * 40}]},
            id="sha1-rejected"),
        pytest.param(
            {"version": 1, "count": 1,
             "hashes": [{"name": "a.sys", "sha256": "z" * 64}]},
            id="non-hex"),
        pytest.param(
            {"version": 1, "count": 1,
             "hashes": [{"name": 7, "sha256": SHA_A}]},
            id="name-not-string"),
        pytest.param(
            {"version": 1, "count": 1, "hashes": [{"sha256": SHA_A}]},
            id="name-missing"),
        pytest.param(
            {"version": 1, "count": 1, "hashes": ["nope"]},
            id="entry-not-dict"),
        pytest.param(
            {"version": 1, "count": True, "hashes": []},
            id="count-bool"),
    ],
)
def test_load_rejects_invalid_documents(workdir: Path, document: object) -> None:
    target = _write_doc(workdir / "list.json", document)

    loaded = load(target)

    assert loaded == {
        "version": 0,
        "count": 0,
        "hashes": [],
        "error": loaded["error"],
    }
    assert loaded["error"]


def test_load_rejects_bad_hash_without_exposing_partial_list(workdir: Path) -> None:
    document = _base_doc_with([
        {"name": "good.sys", "sha256": SHA_A},
        {"name": "bad.sys", "sha256": "abc"},
    ])
    target = _write_doc(workdir / "list.json", document)

    loaded = load(target)

    assert loaded["version"] == 0
    assert loaded["count"] == 0
    assert loaded["hashes"] == []
    assert "64 位十六进制" in loaded["error"]
    assert hashes(target) == []
    assert names(target) == []


def _base_doc_with(rows: list[dict]) -> dict:
    return {
        "version": 1,
        "source": "https://example.invalid/list",
        "updated_at": 1700000000,
        "count": len(rows),
        "hashes": rows,
    }


# ---------------------------------------------------------------- hashes / names
def test_hashes_returns_32_byte_digests(workdir: Path) -> None:
    target = _write_doc(workdir / "list.json", _base_doc_with([
        {"name": "asio32.sys", "sha256": SHA_A},
        {"name": "asio64.sys", "sha256": SHA_C},
    ]))

    result = hashes(target)

    assert result == [bytes.fromhex(SHA_A), bytes.fromhex(SHA_C)]
    assert all(isinstance(item, bytes) and len(item) == 32 for item in result)


def test_hashes_returns_full_list_without_fixed_cap(workdir: Path) -> None:
    rows = [{"name": f"driver{i}.sys", "sha256": f"{i:064x}"} for i in range(9000)]
    target = _write_doc(workdir / "list.json", _base_doc_with(rows))

    result = hashes(target)

    assert len(result) == 9000
    assert result[0] == bytes.fromhex(f"{0:064x}")
    assert result[-1] == bytes.fromhex(f"{8999:064x}")


def test_hashes_and_names_return_empty_for_missing_file(workdir: Path) -> None:
    missing = workdir / "missing.json"
    assert hashes(missing) == []
    assert names(missing) == []


def test_names_returns_lowercase_sys_names_only(workdir: Path) -> None:
    target = _write_doc(workdir / "list.json", _base_doc_with([
        {"name": "ASIO32.SYS", "sha256": SHA_A},
        {"name": "Agent64", "sha256": SHA_E},  # 非 .sys：不返回
        {"name": "thing.sys", "sha256": SHA_C},
        {"name": "asio32.sys", "sha256": SHA_D},  # 去重
        {"name": "Driver.SYS", "sha256": SHA_F},
        {"name": "Driver.sys", "sha256": SHA_G},
    ]))

    assert names(target) == ["asio32.sys", "driver.sys", "thing.sys"]
