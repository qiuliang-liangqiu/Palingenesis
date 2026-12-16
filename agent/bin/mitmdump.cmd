@echo off
for /f "delims=" %%i in ('python -c "import sysconfig; print(sysconfig.get_path('scripts', scheme='nt_user'))"') do set "PYSCRIPTS=%%i"
"%PYSCRIPTS%\mitmdump.exe" %*
