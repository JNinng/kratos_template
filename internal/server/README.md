# internal/server

kratos 三个 transport.Server 的构造与装配，是模板的「接线层」：把 service、middleware 与 crypto 编码钩子组装成可运行的 server，经 [ProviderSet](server.go) 交给 wire。

| 文件 | 职责 |
|------|------|
| [http.go](http.go) | HTTP server：注册 proto 生成的路由 + crypto 四个编码钩子 |
| [grpc.go](grpc.go) | gRPC server：注册服务 + `crypto.Middleware` |
| [background.go](background.go) | 后台定时任务 server（kratos 生命周期托管，间隔热更新） |
| [playground.go](playground.go) | 加解密体验页（go:embed 内嵌 HTML + 手写调试 API） |
| [server.go](server.go) | wire ProviderSet + Background 默认构造 |

## 装配要点

- **中间件链**（http.go / grpc.go 同序）：`Recovery → TraceId → ClientIp → AccessLog → Auth`，gRPC 末尾追加 `Crypto.Middleware`。HTTP 的 crypto 不占中间件链——kratos 进入中间件前请求已完成解码，报文级加解密挂在 `RequestDecoder` / `RequestQueryDecoder` / `ResponseEncoder` / `ErrorEncoder` 四个编码钩子上（机制详见 [middleware README](../middleware/README.md)）。
- **服务注册**：新增 API 时在 http.go 与 grpc.go 各登记一行 `Register<Xxx>HTTPServer` / `Register<Xxx>Server`（完整步骤见根 README「新增 API」）。
- **体验页豁免**：playground 为手写 handler，不经 `ctx.Middleware`（无认证）；报文层经 `server.crypto.http.plaintext_whitelist` 默认条目 `/playground/**` 豁免信封。生产关闭方式：移除 [registerPlayground](playground.go) 调用并删除该白名单条目。

## Background

实现 kratos `transport.Server` 接口，随应用生命周期启动停止；订阅 `background` 配置节，输出间隔原子替换、下次 tick 生效——是「消费者标准模式」的最小参考实现。注意 kratos 传入 Start 的 ctx 不可取消，退出依赖 `Stop()` 关闭 stopCh（幂等）。
