@echo off
setlocal

set "ROOT=%~dp0.."
set "MORMOT=%ROOT%\mORMot2"
set "FPC=D:\lazarus\fpc\3.2.2\bin\x86_64-win64\fpc.exe"
set "INC=%MORMOT%\src;%MORMOT%\src\core;%MORMOT%\src\net"
set "UNITS=%ROOT%;%ROOT%\server;%MORMOT%\src\app;%MORMOT%\src\core;%MORMOT%\src\crypt;%MORMOT%\src\db;%MORMOT%\src\lib;%MORMOT%\src\net;%MORMOT%\src\orm;%MORMOT%\src\rest;%MORMOT%\src\soa;%MORMOT%\src\script;%MORMOT%\src\misc;%MORMOT%\src\tools\mget"

if not exist "%ROOT%\server\lib" mkdir "%ROOT%\server\lib"
if not exist "%ROOT%\server\bin" mkdir "%ROOT%\server\bin"
if not exist "%ROOT%\data" mkdir "%ROOT%\data"

"%FPC%" -B -MDelphi -Sci -O2 -Fi"%INC%" -Fu"%UNITS%" -Fl"%MORMOT%\static\x86_64-win64" -FU"%ROOT%\server\lib" -FE"%ROOT%\server\bin" "%ROOT%\server\WebAuthnDemoServer.lpr"
exit /b %ERRORLEVEL%
