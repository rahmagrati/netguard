@echo off
REM ============================================================
REM  Double-click this file to build the NETGUARD window app.
REM  It makes NETGUARD.exe in this folder, then opens it.
REM ============================================================
cd /d "%~dp0"
set PATH=C:\msys64\ucrt64\bin;%PATH%

echo Building NETGUARD.exe ...
windres gui\netguard.rc -O coff -o gui\netguard_res.o
if errorlevel 1 goto failed
gcc -Wall -DNETGUARD_GUI src\*.c gui\netguard_gui.c gui\netguard_res.o -o NETGUARD.exe -mwindows -lcomctl32 -lcomdlg32 -lshell32 -static
if errorlevel 1 goto failed

echo Done! Opening NETGUARD...
start "" NETGUARD.exe
exit /b 0

:failed
echo.
echo Something went wrong. Is gcc installed (MSYS2, folder C:\msys64)?
pause
