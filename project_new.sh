#!/usr/bin/env bash
# 脚手架脚本：把当前项目复制到同级目录的新项目，并将所有 go_template 替换为新名字。
# 用法：./project_new.sh <new_name>
#   new_name 可为纯名字（my_project）或模块路径（example.com/my_project），
#   目标目录名取最后一段；注意 new_name 中不要出现 '|'（sed 分隔符冲突）。
set -euo pipefail

name="${1:-}"
[[ -n "$name" ]] || { echo "用法：./project_new.sh <new_name>" >&2; exit 1; }
# 项目名合法性：仅字母、数字、点、下划线、连字符；模块路径时各段以 / 分隔
[[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*$ ]] || \
    { echo "项目名不合法：$name（仅允许字母数字 . _ -，模块路径各段以 / 分隔）" >&2; exit 1; }

src="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
dir="${name##*/}"
dest="$(dirname "$src")/${dir}"
# 环境变量前缀：目录名转大写，'.' 和 '-' 归一化为 '_'（如 my-app -> MY_APP）
prefix="${dir^^}"
prefix="${prefix//[.-]/_}"
# 目标目录：不存在则创建；已存在则必须为空
if [[ -e "$dest" ]] && [[ -n "$(ls -A "$dest")" ]]; then
    echo "目标目录非空：$dest" >&2
    exit 1
fi
mkdir -p "$dest"
tar -C "$src" --exclude=./.git --exclude=./logs --exclude=./build/dist --exclude='*.exe' -cf - . | tar -C "$dest" -xf -

# 文件名替换（如 go_template.yaml -> <dir>.yaml；目录名取最后一段，不含模块路径前缀）
find "$dest" -name '*go_template*' | while IFS= read -r p; do
    base="$(basename "$p")"
    mv "$p" "$(dirname "$p")/${base//go_template/$dir}"
done

# 文件内容替换（仅文本类文件；保持原换行符不变）
find "$dest" -type f \( \
    -name '*.go' -o -name '*.mod' -o -name '*.sum' -o \
    -name '*.yaml' -o -name '*.yml' -o -name '*.json' -o \
    -name '*.cmd' -o -name '*.sh' -o -name '*.md' -o \
    -name 'dockerfile' -o -name '.gitignore' -o -name '.gitattributes' \
\) -print0 | xargs -0 sed -i -e "s|go_template|$name|g" -e "s|GO_TEMPLATE|$prefix|g"

echo "created: $dest"
