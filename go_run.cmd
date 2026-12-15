@echo off
rem Local run script (cmd / PowerShell): go run ./cmd/app
rem Extra args are passed through, e.g.: go_run.cmd --conf configs/go_template.yaml
setlocal
cd /d "%~dp0"
go run ./cmd/app --conf configs/go_template.yaml %*
