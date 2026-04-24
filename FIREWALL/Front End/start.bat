@echo off
title Centralized Firewall System
color 0A

echo.
echo  =========================================
echo   CENTRALIZED FIREWALL SYSTEM
echo   Starting all services...
echo  =========================================
echo.

:: Start capture engine in new terminal
echo [1/3] Starting Packet Capture Engine...
start "Capture Engine" cmd /c "cd /d "C:\Users\kingr\OneDrive\Desktop\FIREWALL\cap" && python capture.py"

:: Wait 2 seconds
timeout /t 2 /nobreak > nul

:: Start backend in new terminal
echo [2/3] Starting Backend API...
start "Backend API" cmd /c "cd /d "C:\Users\kingr\OneDrive\Desktop\FIREWALL\backend" && python app.py"

:: Wait 3 seconds for backend to initialize
timeout /t 3 /nobreak > nul

:: Open dashboard in browser
echo [3/3] Opening Dashboard...
start "" start "" "C:\Users\kingr\OneDrive\Desktop\FIREWALL\Front End\index.html"

echo.
echo  =========================================
echo   All systems running.
echo   Close this window to keep running.
echo  =========================================
echo.
pause