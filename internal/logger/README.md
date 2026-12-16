# internal/logger

zap 日志封装：由配置独立构建日志实例（支持任意多实例，[New](logger.go)），包级实例支持配置热更新（整体重建后原子替换）。推崇 `zap.String()` 等强类型字段风格，直接使用原生 `*zap.Logger`，不使用 SugaredLogger。

## 多实例布局

| 实例 | 包 | 配置节 | 默认输出 |
|------|-----|--------|----------|
| 主日志 | 本包（`logger.Info` 等） | `log` | 控制台 + logs/kratos_template_name.log |
| 数据日志 | [internal/datalog](../datalog/datalog.go)（`datalog.Info` 等） | `data_log` | 仅 logs/data_log.log |

两个实例包的 API 完全同构（`Debug/Info/Warn/Error` ± `Ctx` 变体），实例构建复用本包的 `New`。新增实例：conf.proto 的 `Bootstrap` 登记配置节并 `make config`，再新建包适配（参照 datalog），不做注册表泛化。

## 机制

- **实例构建**：[builder.go](builder.go) 提供通用构件（级别解析 / 编码器 / 输出目标）；文件按 `format` 编码、控制台按 `console_format` 编码（缺省跟随 format），双输出经 `NewTee` 合并；轮转由 lumberjack 承担（size / age / backups / compress）。
- **热更新**：`Update(cfg)` 经 `proto.Equal` 判变，重建后原子替换 `Log`，旧实例 Sync 并关闭句柄；启动时有控制台 info 兜底实例（[Default](logger.go)），保证配置加载前的调用安全。
- **ctx 追踪字段**：`*Ctx` 变体经 [OtelFields](logger.go) 从 ctx 的 SpanContext 注入 trace_id / span_id / trace_flags（otel 日志语义命名）；SpanContext 由 [TraceId 中间件](../middleware/README.md)放入 ctx，业务与下游日志自动关联链路。
- **slog 桥接**：[slog.go](slog.go) 将 zap 适配为 `slog.Handler`（kratos v3 日志体系基于 log/slog），属性转强类型字段，caller 已做桥接层偏移；[internal/app](../app/README.md) 用 `AsSlogHandler` 组装 kratos 默认日志，并随热更新重挂（`setupDefaultLog`）。
