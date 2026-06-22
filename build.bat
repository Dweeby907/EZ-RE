@echo off
REM ====================================================================
REM  EZ-RE  -  one-click rebuild of the standalone Windows .exe
REM  Double-click this file to (re)create dist\EZ-RE.exe
REM ====================================================================
echo Installing/updating dependencies...
python -m pip install -r requirements.txt

echo.
echo Building EZ-RE.exe ...
python -m PyInstaller --noconfirm --onefile --windowed --name "EZ-RE" --collect-all capstone --hidden-import pefile ezre_gui.py

echo.
echo Done!  Your program is at:  dist\EZ-RE.exe
pause
