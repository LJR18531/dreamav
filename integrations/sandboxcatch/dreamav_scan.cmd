@echo off
REM DreamAV 单文件扫描（供 SandboxCatch 用 QProcess 调用）
REM 用法: dreamav_scan.cmd <文件路径>
REM 输出: stdout 为纯 JSON 数组；退出码 0=完成 3=恶意 4=可疑 1=错误
setlocal
for %%I in ("%~dp0..\..") do set "DA_ROOT=%%~fI"
set "PY=%DA_ROOT%\.venv\Scripts\python.exe"
if not exist "%PY%" (
  echo {"error":"python venv not found: %PY%"} 1>&2
  exit /b 1
)
pushd "%DA_ROOT%"
"%PY%" -m dreamav scan "%~1" --json - --quiet --no-cnn
set "RC=%ERRORLEVEL%"
popd
exit /b %RC%
