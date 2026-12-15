# internal/middleware

kratos transport 中间件与配套安全组件。HTTP 与 gRPC 服务器共用同一组件实例（crypto 按链路各持独立状态）；带配置的组件支持热更新——构造时编译配置生效，随后经 `config.Manager.Subscribe` 订阅 `server` 配置节，变更时原子替换编译态（`atomic.Pointer`），请求路径无锁读取（消费者标准模式，详见 [config README](../config/README.md)）。

## 组件一览

| 组件 | 文件 | 能力 | 配置 |
|------|------|------|------|
| Recovery | [recovery.go](recovery.go) | panic 捕获，统一 500（kratos 标准错误格式） | 无 |
| TraceId | [trace_id.go](trace_id.go) | W3C traceparent 提取/生成，回写响应头（Traceparent / X-Trace-ID / X-Request-ID） | server.trusted_proxies |
| ClientIp | [client_ip.go](client_ip.go) | 客户端 IP 解析，写入 context（`GetClientIp`） | server.trusted_proxies |
| AccessLog | [access_log.go](access_log.go) | 访问日志：operation / client_ip / method / path / status / cost，trace_id 经 ctx 自动注入 | 无 |
| Authenticator | [auth.go](auth.go) | Bearer 认证 + 白名单，token 提取后透传 context（`GetAccessToken`），拒绝原因分类日志 | server.auth |
| TrustedProxy | [trusted_proxy.go](trusted_proxy.go) | 可信代理判定（IP / CIDR 列表），转发头采信的前提 | server.trusted_proxies |
| Crypto | [crypto.go](crypto.go) | 信封加解密（HTTP / gRPC 双链路独立）+ 体验页模拟原语 | server.crypto.http / .grpc |
| TokenStore | [token_store.go](token_store.go) | 内存 token 容器（演示用，生产替换 Redis/OAuth/JWT） | 无 |

[keys.go](keys.go) 定义私有 context 键，读取入口：`GetClientIp(ctx)` / `GetAccessToken(ctx)`。

## 中间件链装配

装配在 [internal/server](../server/README.md) 完成（wire 注入），HTTP 与 gRPC 同序：

`Recovery → TraceId → ClientIp → AccessLog → Auth`，gRPC 末尾追加 `Crypto.Middleware`。

crypto 的 HTTP 部分不占中间件链：kratos 进入中间件时请求已完成解码（HTTP 先 Bind 再进链；gRPC 在 codec 层完成 Unmarshal），报文级加解密挂在 HTTP server 的四个编码钩子上——`RequestDecoder`（ctx.Bind 路径）与 `RequestQueryDecoder`（ctx.BindQuery 路径，GET 无 body 请求的信封验证口）、`ResponseEncoder`、`ErrorEncoder`。

## 公共机制

- **可信代理**：`TrustedProxy.Trusted(ctx)` 是 TraceId（采信上游 traceparent / X-Request-ID）与 ClientIp（采信 X-Real-Ip）的共同前提；列表为空 = 全信任（默认），非空时仅直连对端命中 IP/CIDR 列表的请求采信转发头。
- **白名单编译规则**：auth.whitelist 与 crypto.plaintext_whitelist 共用同一规则（[auth.go](auth.go) `newAuthState` / [crypto.go](crypto.go) `compileWhitelist`）——`/**` 结尾按前缀匹配（命中前缀及其 `/` 子路径），其余精确匹配；HTTP 填请求路径，gRPC 填 operation，命中任一即放行。
- **热更新判变**：编译态持有原始配置快照，`proto.Equal` 判变，无变化跳过重建；回调内构建失败保留旧实例。

## Crypto 深入

信封协议本身（字段、签名串、验证顺序、密钥环轮换）在 [pkg/crypto](../../pkg/crypto/README.md)，本目录负责策略门控与链路接线：

- **双链路独立**：`server.crypto.http` 与 `server.crypto.grpc` 各自编译状态、密钥环与算法白名单（如 HTTP 开加密、gRPC 内网 TLS 不开）；公钥按链路经 `/v1/crypto/key` 分发（[internal/service](../service/README.md)）。
- **HTTP header 信封**：材料进 `X-Envelope-*` header，body 只留密文（POST）或为空（GET）；存在任一 `X-Envelope-*` header 即信封请求。明文门控：白名单路径强制明文（其上的信封请求拒绝），非白名单请求受 `none` 对称算法白名单门控——禁 none 即禁明文，POST/GET 一律拒绝（GET 缺口在 QueryDecoder 同步闭合）。
- **gRPC body 信封**：构造时注册自定义 codec 覆盖 kratos 默认 `"json"` codec（信封自包含于 body，不依赖 metadata）；codec 接口拿不到 operation，明文门控移至 `Crypto.Middleware`——codec 检测到明文报文时在请求消息指针上打标记，中间件按 operation 判定白名单后放行或拒绝。
- **密钥 stash 通道**：请求解出的 kD/kE 挂在消息指针上（HTTP 为 `*http.Request`，gRPC 为请求消息）经 `sync.Map` 传递；gRPC 侧由 Middleware 从 req 指针转移到 reply 指针，codec Marshal 消费后清理——codec 接口无上下文，指针寻址是唯一按请求传递通道。
- **体验页原语**：`EncryptAsymmetric` / `SimulateEnvelope` 等调试演示原语独立在 [crypto_playground.go](crypto_playground.go)，不参与请求链路；复用 `openHeaderEnvelope` 验证管道逐步输出信封中间产物，页面路由与生产关闭方式见 [server/playground.md](../server/playground.md)。

## 扩展指引

- **新增通用中间件**：新建文件返回 `middleware.Middleware`，在 internal/server 的 http.go / grpc.go 中间件链登记；注意 TraceId / ClientIp 须在 AccessLog 之前（访问日志依赖其写入的 ctx 字段）。
- **替换 TokenStore**：[token_store.go](token_store.go) 为演示实现（预置 token "test"），生产替换为 Redis 等共享存储或接入 OAuth/JWT；`Authenticator` 仅依赖其 `Valid`。
- **新增算法**：在 pkg/crypto 实现协议原语并扩展 `SupportedXxxAlgorithms` 后，配置白名单即可启停，keygen 子命令与体验页自动跟随。
