# internal/app

命令行入口与 kratos 应用组装：cobra 根命令（不带子命令时直接启动服务）+ `version` / `keygen` 子命令。

| 文件 | 职责 |
|------|------|
| [root.go](root.go) | 根命令与 run 流程：加载配置 → 初始化两级日志 → 注册热更新订阅 → wire 组装 → 运行 |
| [keygen.go](keygen.go) | `keygen` 子命令：交互勾选算法生成 RSA 私钥 PEM 到 certs/（默认），随机 8 位同时作为建议的密钥 id，输出可直接粘贴的配置片段 |
| [version.go](version.go) | `version` 子命令：输出版本信息（ldflags 注入） |

## 装配解耦

`AppInjector` 类型由 cmd 层提供（wire 注入器），命令层与依赖注入解耦——本包不反向引用 cmd 包。配置加载、日志初始化与 OnChange 注册留在 `run()`，wire 只组装 servers + service + kratos.App（与 kratos-layout 一致）。

## 退出顺序

收到 SIGTERM/SIGQUIT/SIGINT 后，AfterStop 依次执行：停配置监听 → 关数据日志 → 关主日志，保证退出过程的日志能落盘；`kratos.StopTimeout(5s)` 控制在途请求的优雅关停等待。
