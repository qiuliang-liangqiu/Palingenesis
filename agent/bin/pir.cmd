@ECHO off
REM pir = pi + history (same as: pi --resume)
SETLOCAL
CALL "%~dp0pi.cmd" --resume %*
EXIT /B %ERRORLEVEL%
