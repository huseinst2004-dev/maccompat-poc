@echo off
cd /d "%~dp0"
where pythonw >nul 2>nul && (start "" pythonw MacCompat_GUI.pyw) || (python MacCompat_GUI.pyw & pause)
