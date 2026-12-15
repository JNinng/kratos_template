#!/usr/bin/env bash
# 本地启动脚本（Linux）：go run ./cmd/app
# 额外参数透传给程序，如：./go_run.sh --conf configs/go_template.yaml
cd "$(dirname "$0")" || exit 1
go run ./cmd/app --conf configs/go_template.yaml "$@"
