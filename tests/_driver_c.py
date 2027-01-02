"""Compile a plain C program in the pytest temp directory. No WDK or devices."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest


def _compile(tmp_path: Path) -> Path:
    exe = tmp_path / ("offline.exe" if os.name == "nt" else "offline")
    cl = ["cl", "/nologo", "/TC", "/utf-8", "/W4", "/UNDEBUG", "/Fe:offline.exe", "test.c"]
    if shutil.which("cl"):
        subprocess.run(cl, check=True, cwd=tmp_path, timeout=240)
        return exe
    vswhere = Path(os.environ.get("ProgramFiles(x86)", "")) / "Microsoft Visual Studio/Installer/vswhere.exe"
    if os.name == "nt" and vswhere.is_file():
        found = subprocess.check_output([
            str(vswhere), "-latest", "-products", "*", "-utf8", "-requires",
            "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-find", r"VC\Auxiliary\Build\vcvars64.bat",
        ], encoding="utf-8", timeout=90).strip()
        if found and Path(found).is_file():
            # Avoid initializing a developer shell if the project's SDK is installed.
            vc_root = Path(found).parents[2] / "Tools/MSVC"
            sdk = Path(os.environ["ProgramFiles(x86)"]) / "Windows Kits/10"
            ucrt = sdk / "Include/10.0.26100.0/ucrt"
            libs = sdk / "Lib/10.0.26100.0"
            if (vc_root.is_dir() and (ucrt / "assert.h").is_file()
                    and (libs / "ucrt/x64/libucrt.lib").is_file()
                    and (libs / "um/x64/kernel32.lib").is_file()):
                for vc in sorted(vc_root.iterdir(), reverse=True):
                    compiler = vc / "bin/Hostx64/x64/cl.exe"
                    if not compiler.is_file() or not (vc / "lib/x64/libcmt.lib").is_file():
                        continue
                    cmd = [str(compiler), *cl[1:], f"/I{vc / 'include'}", f"/I{ucrt}", "/link",
                           f"/LIBPATH:{vc / 'lib/x64'}", f"/LIBPATH:{libs / 'ucrt/x64'}",
                           f"/LIBPATH:{libs / 'um/x64'}"]
                    subprocess.run(cmd, check=True, cwd=tmp_path, timeout=240)
                    return exe
            env = dict(os.environ, TEST_VCVARS=found)
            (tmp_path / "compile.cmd").write_text(
                '@call "%TEST_VCVARS%" >nul || exit /b 1\n' + ' '.join(cl) + '\n', encoding="ascii")
            subprocess.run(["cmd.exe", "/d", "/c", "compile.cmd"], cwd=tmp_path,
                           check=True, env=env, timeout=360)
            return exe
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        pytest.skip("No user-mode C compiler")
    subprocess.run([cc, "-std=c11", "-Wall", "-o", exe.name, "test.c"],
                   cwd=tmp_path, check=True, timeout=60)
    return exe


def run_harness(tmp_path: Path, source: str) -> None:
    shutil.copyfile(Path(__file__).with_name(source), tmp_path / "test.c")
    subprocess.run([str(_compile(tmp_path))], check=True, cwd=tmp_path, timeout=60)
