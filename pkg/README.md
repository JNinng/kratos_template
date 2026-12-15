# pkg

可跨项目复用的独立包（不依赖 `internal/*`）。

| 包 | 能力 | 说明 |
|----|------|------|
| [crypto](crypto/README.md) | 信封加解密协议原语 | RSA-OAEP + HMAC-SHA256 + AES-256-GCM，服务 [internal/middleware](../internal/middleware/README.md) 的 crypto 组件 |
| [id](id/id.go) | ID 生成 | 实例 ID（IP+PID）、W3C TraceID / SpanID |
| [ip](ip/ip.go) | 本机 IP 探测 | 环境变量 → 默认路由出口（UDP 探测不发包）→ 网卡，进程内缓存 |
| [safe](safe/string.go) | 日志安全 | body 截断（SafeBody）、字符串掩码（MaskString4） |
| [version](version/version.go) | 版本信息 | 构建时经 ldflags 注入 Version/Commit/Date |
