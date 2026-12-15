@echo off
rem Organization: Data in Peta
rem Author: Arpana Shrivastva
rem tlb-set-gui-admin-password - set the TLB agent GUI admin password.
rem Run in an elevated Command Prompt. "-reset" goes back to the default password.
setlocal
if /i "%~1"=="-reset" goto run
for /f "usebackq delims=" %%p in (`powershell -NoProfile -Command "$p = Read-Host 'New GUI admin password' -AsSecureString; [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($p))"`) do set "TUNNELLB_NEW_PASSWORD=%%p"
:run
"%~dp0tunnellb-agent.exe" gui-password %*
endlocal
