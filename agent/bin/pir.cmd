@ECHO off
REM pir = pi + history (same as: pi --resume)
CALL pi --resume %*
EXIT /B %ERRORLEVEL%
