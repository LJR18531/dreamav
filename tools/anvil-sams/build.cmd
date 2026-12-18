@echo off
rem Rebuild Anvil-SAMS DLLs used by dreamav/scan/sams.py.
rem   anvil-sams-avx2.dll : /arch:AVX2 (fast; requires AVX2 CPU)
rem   anvil-sams.dll      : portable build (fallback for CPUs without AVX2)
call "D:\Program Files\Visual Stadio\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
cd /d %~dp0\..\..

cl /nologo /LD /MT /O2 /std:c++20 /EHsc /DSAMS_EXPORTS ^
   /I third_party\anvil-sams\include ^
   /Fo:tools\anvil-sams\avx2\ /Fe:tools\anvil-sams\anvil-sams-avx2.dll ^
   third_party\anvil-sams\src\sams.cpp /arch:AVX2
if errorlevel 1 goto :end

cl /nologo /LD /MT /O2 /std:c++20 /EHsc /DSAMS_EXPORTS ^
   /I third_party\anvil-sams\include ^
   /Fo:tools\anvil-sams\portable\ /Fe:tools\anvil-sams\anvil-sams.dll ^
   third_party\anvil-sams\src\sams.cpp
if errorlevel 1 goto :end

del /q tools\anvil-sams\avx2\*.obj tools\anvil-sams\portable\*.obj 2>nul
del /q tools\anvil-sams\*.lib tools\anvil-sams\*.exp 2>nul
del /q tools\anvil-sams\avx2\*.lib tools\anvil-sams\avx2\*.exp 2>nul
del /q tools\anvil-sams\portable\*.lib tools\anvil-sams\portable\*.exp 2>nul

:end
