@echo off
title VERITAS // AI Detective Investigation Agent
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0server.ps1" -Port 8765 -OpenBrowser
pause
