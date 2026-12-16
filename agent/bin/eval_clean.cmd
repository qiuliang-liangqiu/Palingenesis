@echo off
setlocal
if "%TEAM_ROOT%"=="" set "TEAM_ROOT=%USERPROFILE%\.pi\agent\teams-run-%DATE:~0,4%%DATE:~5,2%%DATE:~8,2%-%TIME:~0,2%%TIME:~3,2%%TIME:~6,2%"
set "TEAM_ROOT=%TEAM_ROOT: =0%"
if not exist "%TEAM_ROOT%" mkdir "%TEAM_ROOT%"
set "EVAL_CLEANROOM=1"
if "%TBENCH_TRIAGE%"=="" set "TBENCH_TRIAGE=0"
if "%TEAM_AUTO_NEXT%"=="" set "TEAM_AUTO_NEXT=1"
echo [eval_clean] TEAM_ROOT=%TEAM_ROOT%
echo [eval_clean] cleanroom=1 triage=%TBENCH_TRIAGE% auto_next=%TEAM_AUTO_NEXT%
for /L %%i in (1,1,3) do (
  python "%USERPROFILE%\.pi\agent\bin\team_pool.py" next --start
)
endlocal
