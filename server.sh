#!/usr/bin/env bash
# =============================================================================
# server.sh - kratos_template_name Linux 服务注册脚本（幂等）
#
# 服务器部署布局（release 压缩包解压后的目录，本脚本所在目录即部署目录）：
#   /opt/kratos_template_name/
#   ├── kratos_template_name              # 二进制
#   ├── configs/
#   │   └── kratos_template_name.yaml     # 配置
#   └── server.sh                # 本脚本
#
# clone 构建场景：仓库根目录即脚本所在目录，构建时输出二进制到脚本同目录
# （go build -o kratos_template_name ./cmd/app），或修改顶部 BIN_SRC 指向产物路径
#
# 用法（root 直接执行；有 sudo 时非 root 会自动提升）：
#   ./server.sh install [bin_path]  # 注册并启动 systemd 服务（可选参数指定二进制路径；重复执行安全）
#   ./server.sh restart         # 重启服务
#   ./server.sh status          # 查看服务状态
#   ./server.sh stop            # 停止服务
#   ./server.sh logs            # 实时跟踪日志（Ctrl+C 退出）
#   ./server.sh uninstall       # 停止、禁用并移除服务（保留配置与日志）
#
# 幂等性说明：
#   - 二进制变化检测：与上次安装记录（.kratos_template_name.md5）比 md5，
#     覆盖新版后 install 自动重启
#   - 配置文件仅在目标不存在时安装，绝不覆盖线上配置
#   - systemd unit 内容有变化才重写并 daemon-reload
#   - 用户/目录/服务启用均为"不存在才创建"
# =============================================================================
set -euo pipefail

# --------------------------- 可配置项（按需修改） ---------------------------
SERVICE_NAME="kratos_template_name"                       # systemd 服务名
INSTALL_DIR="/opt/kratos_template_name"                   # 安装目录
BIN_NAME="kratos_template_name"                           # 二进制文件名
BIN_SRC=""                                       # 二进制源路径（留空=脚本同目录的 kratos_template_name；建议填绝对路径）
CONFIG_NAME="kratos_template_name.yaml"                   # 配置文件名
RUN_USER="kratos_template_name"                           # 运行服务的系统用户
MANAGE_USER=1                                    # 运行用户管理：1=自动创建/删除（默认），0=不管理（需预先存在）

# 源文件：默认与本脚本同目录（release 解压布局，见文件头说明；配置位于 configs/ 子目录）
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_SRC="${BIN_SRC:-${SCRIPT_DIR}/${BIN_NAME}}"
CONFIG_SRC="${SCRIPT_DIR}/configs/${CONFIG_NAME}"

# 派生路径（服务内具体配置路径）
BIN_DST="${INSTALL_DIR}/${BIN_NAME}"
CONFIG_DST="${INSTALL_DIR}/${CONFIG_NAME}"
LOG_DIR="${INSTALL_DIR}/logs"

# ------------------------------- 工具函数 -----------------------------------
info()  { echo "[INFO]  $*"; }
warn()  { echo "[WARN]  $*" >&2; }
die()   { echo "[ERROR] $*" >&2; exit 1; }

need_root() {
    [[ "$(id -u)" -eq 0 ]] && return 0
    # 有 sudo 则自动提升重执行
    if command -v sudo >/dev/null 2>&1; then
        exec sudo "$0" "$@"
    fi
    # 无 sudo 的精简环境（如容器）：提示切换 root 后直接执行
    die "当前用户非 root 且系统无 sudo，请切换到 root（su -）后直接执行：$0 $*"
}

file_md5() { md5sum "$1" 2>/dev/null | awk '{print $1}' || true; }

# 依赖命令检查：缺任一即报错退出（journalctl 仅 logs 用到，缺失时由 do_logs 自行降级提示）
check_deps() {
    local cmd missing=()
    for cmd in systemctl useradd userdel chmod chown install md5sum awk; do
        command -v "$cmd" >/dev/null 2>&1 || missing+=("$cmd")
    done
    if ((${#missing[@]})); then
        die "缺少依赖命令：${missing[*]}
本脚本依赖 systemd 管理服务，请确认在安装了 systemd 的 Linux 环境中执行"
    fi
}

# ------------------------------- 基础准备 -----------------------------------
prepare_env() {
    # 1. 系统用户（MANAGE_USER=1 时幂等创建；=0 时要求预先存在）
    if [[ "$MANAGE_USER" == 1 ]]; then
        if ! id "$RUN_USER" &>/dev/null; then
            useradd --system --no-create-home --shell /usr/sbin/nologin "$RUN_USER"
            info "已创建系统用户：$RUN_USER"
        else
            info "系统用户已存在：$RUN_USER"
        fi
    else
        id "$RUN_USER" &>/dev/null || die "MANAGE_USER=0 但运行用户 $RUN_USER 不存在，请预先创建后再执行 install"
        info "运行用户由外部管理，跳过创建：$RUN_USER"
    fi

    # 2. 目录（幂等：mkdir -p 本身幂等）
    mkdir -p "$INSTALL_DIR" "$LOG_DIR"
    chown -R "$RUN_USER:$RUN_USER" "$INSTALL_DIR"
    info "目录就绪：$INSTALL_DIR"
}

# ------------------------------- 安装动作 -----------------------------------
do_install() {
    need_root "$@"
    prepare_env

    local bin_changed=false
    local md5_file="${INSTALL_DIR}/.${BIN_NAME}.md5"

    # 二进制来源优先级：install 第二参数 > 顶部 BIN_SRC > 脚本同目录默认值
    if [[ -n "${2:-}" ]]; then
        BIN_SRC="$2"
        info "使用指定二进制：$BIN_SRC"
    fi
    [[ -f "$BIN_SRC" ]] || die "二进制不存在：$BIN_SRC
可任选其一解决：
  1) clone 构建场景：cd ${SCRIPT_DIR} && go build -o ${BIN_NAME} ./cmd/app（输出到脚本同目录）
  2) 执行时指定二进制路径：$0 install <二进制路径>
  3) 修改本脚本顶部可配置项 BIN_SRC，指向实际产物路径"

    # 变化检测：与状态文件记录的"上次安装时的 md5"比对（首次安装视为有变化）
    local cur_md5 saved_md5=""
    if [[ "$BIN_SRC" != "$BIN_DST" ]]; then
        install -m 0755 "$BIN_SRC" "$BIN_DST"
        info "二进制已安装：$BIN_DST"
    fi
    cur_md5=$(file_md5 "$BIN_DST")
    [[ -f "$md5_file" ]] && saved_md5="$(cat "$md5_file")"
    if [[ "$cur_md5" != "$saved_md5" ]]; then
        bin_changed=true
    fi

    # 配置：目标不存在才安装，绝不覆盖线上已修改的配置
    if [[ ! -f "$CONFIG_DST" ]]; then
        install -m 0640 -o "$RUN_USER" -g "$RUN_USER" "$CONFIG_SRC" "$CONFIG_DST"
        info "配置已安装：$CONFIG_DST"
    else
        info "配置已存在，保留不动：$CONFIG_DST"
    fi

    chmod 0755 "$BIN_DST"
    chown "$RUN_USER:$RUN_USER" "$BIN_DST" "$LOG_DIR"
    info "二进制权限已设置：0755 $BIN_DST"

    # 3. systemd unit（幂等：内容相同则不重写）
    local unit="/etc/systemd/system/${SERVICE_NAME}.service"
    local unit_content
    unit_content=$(cat <<EOF
[Unit]
Description=${SERVICE_NAME} Service
After=network-online.target
Wants=network-online.target
# 不限制重启次数：崩溃后无限自动重启（默认 10s 内 5 次会触发 start-limit 停止重启）
StartLimitIntervalSec=0

[Service]
Type=simple
User=${RUN_USER}
Group=${RUN_USER}
ExecStart=${BIN_DST} --conf ${CONFIG_DST}
WorkingDirectory=${INSTALL_DIR}
# always：无论异常崩溃、被 kill 还是正常退出，均自动重启（正常退出也拉起，保证常驻）
Restart=always
RestartSec=5
KillSignal=SIGTERM
TimeoutStopSec=10
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
)
    if [[ -f "$unit" ]] && [[ "$unit_content" == "$(cat "$unit")" ]]; then
        info "unit 文件无变化：$unit"
    else
        printf '%s\n' "$unit_content" > "$unit"
        systemctl daemon-reload
        info "unit 文件已写入：$unit"
    fi

    # 4. 启用并启动（幂等：enable 已启用时无副作用）
    systemctl enable "$SERVICE_NAME" >/dev/null 2>&1
    if [[ "$bin_changed" == true ]]; then
        systemctl restart "$SERVICE_NAME"
        info "二进制更新，服务已重启"
    elif ! systemctl is-active --quiet "$SERVICE_NAME"; then
        systemctl start "$SERVICE_NAME"
        info "服务已启动"
    else
        info "服务运行中，无需操作"
    fi

    # 重启成功后记录当前二进制 md5，供下次 install 检测覆盖更新
    printf '%s\n' "$cur_md5" > "$md5_file"
    systemctl status "$SERVICE_NAME" --no-pager -l || true
}

# ------------------------------- 其他动作 -----------------------------------
do_restart() { need_root "$@"; systemctl restart "$SERVICE_NAME"; info "服务已重启"; }
do_stop()    { need_root "$@"; systemctl stop "$SERVICE_NAME";    info "服务已停止"; }
do_status()  { systemctl status "$SERVICE_NAME" --no-pager -l || true; }

# 实时跟踪服务日志（Ctrl+C 退出）；额外参数透传给 journalctl，如：./server.sh logs -n 200 --no-pager
do_logs() {
    journalctl -u "$SERVICE_NAME" -n 50 -f "$@" 2>&1 || \
        die "journalctl 不可用（可能是容器内无 journald），请直接查看文件日志：tail -f ${LOG_DIR}/kratos_template_name.log"
}

do_uninstall() {
    need_root "$@"
    systemctl stop "$SERVICE_NAME" 2>/dev/null || true
    systemctl disable "$SERVICE_NAME" 2>/dev/null || true
    rm -f "/etc/systemd/system/${SERVICE_NAME}.service" \
          "${INSTALL_DIR}/.${BIN_NAME}.md5"
    # 移除专用运行用户（仅 MANAGE_USER=1 时；属主错位的文件会在重装 prepare_env 的 chown -R 中重新对齐）
    if [[ "$MANAGE_USER" == 1 ]] && id "$RUN_USER" &>/dev/null; then
        userdel "$RUN_USER" 2>/dev/null || warn "用户 $RUN_USER 移除失败（可能有进程仍在使用），可手动执行：userdel $RUN_USER"
    fi
    systemctl daemon-reload
    systemctl reset-failed "$SERVICE_NAME" 2>/dev/null || true
    info "服务已移除（安装目录 $INSTALL_DIR 与日志保留，如需清理请手动删除）"
}

# --------------------------------- 入口 --------------------------------------
check_deps
case "${1:-}" in
    install)   do_install "$@" ;;
    restart)   do_restart "$@" ;;
    stop)      do_stop "$@" ;;
    status)    do_status ;;
    logs)      shift; do_logs "$@" ;;
    uninstall) do_uninstall "$@" ;;
    *) die "用法：sudo $0 {install [bin_path]|restart|stop|status|logs|uninstall}" ;;
esac
