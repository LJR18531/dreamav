@echo off
setlocal
rem Rebuild Anvil-SAMS DLLs used by dreamav/scan/sams.py.
rem   anvil-sams-avx2.dll : /arch:AVX2 (fast; requires AVX2 CPU)
rem   anvil-sams.dll      : portable build (fallback for CPUs without AVX2)
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" (
    >&2 echo Missing vswhere.exe. Install Visual Studio C++ Build Tools.
    exit /b 1
)
for /f "usebackq delims=" %%I in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "DAV_VS=%%I"
if not defined DAV_VS exit /b 1
call "%DAV_VS%\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
pushd "%~dp0\..\.." || exit /b 1
if not exist tools\anvil-sams\avx2 mkdir tools\anvil-sams\avx2 || goto :failed
if not exist tools\anvil-sams\portable mkdir tools\anvil-sams\portable || goto :failed

cl /nologo /LD /MT /O2 /std:c++20 /EHsc /DSAMS_EXPORTS ^
   /I third_party\anvil-sams\include ^
   /Fo:tools\anvil-sams\avx2\ /Fe:tools\anvil-sams\anvil-sams-avx2.dll ^
   third_party\anvil-sams\src\sams.cpp /arch:AVX2
if errorlevel 1 goto :failed

cl /nologo /LD /MT /O2 /std:c++20 /EHsc /DSAMS_EXPORTS ^
   /I third_party\anvil-sams\include ^
   /Fo:tools\anvil-sams\portable\ /Fe:tools\anvil-sams\anvil-sams.dll ^
   third_party\anvil-sams\src\sams.cpp
if errorlevel 1 goto :failed

del /q tools\anvil-sams\avx2\*.obj tools\anvil-sams\portable\*.obj 2>nul
del /q tools\anvil-sams\*.lib tools\anvil-sams\*.exp 2>nul
del /q tools\anvil-sams\avx2\*.lib tools\anvil-sams\avx2\*.exp 2>nul
del /q tools\anvil-sams\portable\*.lib tools\anvil-sams\portable\*.exp 2>nul

popd
exit /b 0

:failed
popd
exit /b 1
