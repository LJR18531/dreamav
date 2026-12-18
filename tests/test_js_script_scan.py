"""JS/HTA/WSF 静态语义启发：Windows 脚本宿主 + ActiveX + 下载执行链。"""
from __future__ import annotations

from dreamav.scan.pyscan import scan_script_blob


def test_hta_dropper_is_malicious() -> None:
    data = (b"<script>var s=new ActiveXObject('WScript.Shell');"
            b"var h=new ActiveXObject('MSXML2.XMLHTTP');"
            b"s.Run('cmd.exe /c powershell -enc '+h.responseText);</script>")
    result = scan_script_blob(data, "dropper.hta")
    assert result.verdict == "malicious"
    assert "wscript.shell" in result.js_strings


def test_normal_bundle_with_fromcharcode_is_clean() -> None:
    data = (b"function ev(){return eval('1+1')} "
            b"const s=String.fromCharCode(65); export default s;")
    result = scan_script_blob(data, "bundle.js")
    assert result.verdict == "clean"


def test_browser_activexobject_htmlfile_polyfill_is_clean() -> None:
    data = (
        b"var a=new ActiveXObject('htmlfile');"
        b"function x(){return eval('1+1')}"
        b"var s=String.fromCharCode(65);"
        b"var p='powershell -enc AAAA'; export default s;"
    )
    result = scan_script_blob(data, "swagger.js")
    assert result.verdict == "clean"


def test_single_encoded_command_is_suspicious() -> None:
    data = b"powershell -EncodedCommand ZQBjAGgAbwAgAGgAaQA="
    result = scan_script_blob(data, "admin.ps1")
    assert result.verdict == "suspicious"
    assert "-encodedcommand" in result.high_strings


def test_three_shell_markers_malicious() -> None:
    data = (b"var s=new ActiveXObject('WScript.Shell');"
            b"var h=new ActiveXObject('MSXML2.XMLHTTP');"
            b"var a=new ActiveXObject('ADODB.Stream');")
    result = scan_script_blob(data, "x.jse")
    assert result.verdict == "malicious"


def test_two_shell_markers_suspicious() -> None:
    data = b"var a=new ActiveXObject('ADODB.Stream'); a.Open();"
    result = scan_script_blob(data, "y.jse")
    assert result.verdict == "suspicious"


def test_python_still_uses_python_rules() -> None:
    data = b"pynput\nbrowser_cookie3\nlogin data\n"
    result = scan_script_blob(data, "steal.py")
    assert result.verdict in ("suspicious", "malicious")
