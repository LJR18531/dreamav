@echo off
REM DreamAV 目录实时监控（零改动接入 SandboxCatch）
REM 用法: dreamav_watch.cmd <要监控的目录> [jsonl输出路径]
setlocal
for %%I in ("%~dp0..\..") do set "DA_ROOT=%%~fI"
set "PY=%DA_ROOT%\.venv\Scripts\python.exe"
if not exist "%PY%" (
  echo python venv not found: %PY% 1>&2
  exit /b 1
)
if "%~1"=="" (
  echo 用法: dreamav_watch.cmd ^<目录^> [jsonl输出路径] 1>&2
  exit /b 1
)
set "JSONL=%~2"
if "%JSONL%"=="" set "JSONL=%DA_ROOT%\data\reports\sandbox_watch.jsonl"
pushd "%DA_ROOT%"
"%PY%" -m dreamav watch "%~1" --jsonl "%JSONL%" --scan-existing
popd
exit /b 0
