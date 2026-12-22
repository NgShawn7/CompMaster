@echo off
setlocal
set "PYTHONPATH=%~dp0;%PYTHONPATH%"
python -m cm_mcp._cli.cm %*
