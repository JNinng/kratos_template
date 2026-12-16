# 加解密体验页（Playground）

明文调试工具：内嵌单文件 HTML（[web/playground.html](web/playground.html)，go:embed 无外部依赖）+ 手写调试 API（[playground.go](playground.go)），用于直观理解与验证信封协议。协议本体见 [pkg/crypto](../../pkg/crypto/README.md)；模拟原语在 [internal/middleware/crypto_playground.go](../middleware/crypto_playground.go)，与线上加解密机制同源——复用 `openHeaderEnvelope` 验证管道与配置密钥环，仅面向调试演示，不参与请求链路。

## 入口

| 路由 | 能力 |
|------|------|
| `GET /playground` | 体验页 HTML |
| `GET /playground/api/algorithms` | 代码支持的算法清单（`crypto.SupportedXxxAlgorithms`，硬编码，不受配置启停影响） |
| `GET /playground/api/keys?protocol=http\|grpc` | 指定链路密钥环的全部公钥（含 primary 标记），公钥分发接口 `/v1/crypto/key` 的数据源同此 |
| `POST /playground/api/asymmetric/encrypt` / `decrypt` | RSA 加解密（模拟客户端加密 key_cipher / 服务端解密动作） |
| `POST /playground/api/symmetric/encrypt` / `decrypt` | AES-256-GCM 加解密 |
| `POST /playground/api/envelope/simulate` | 信封全链路模拟：客户端侧生成 kD/kE → 加密 → 分发 → 签名，服务端走真实验证管道（`openHeaderEnvelope`），kE 加密响应回环解密比对，逐步输出中间产物；验证失败时输出拒绝原因 |

## 豁免链（为何体验页不经认证与加密）

1. **transport middleware 豁免**：体验页为手写 handler（`srv.Route("/")` 注册），不经 `ctx.Middleware`，认证等中间件不生效
2. **报文层豁免**：crypto 编码钩子按 `server.crypto.http.plaintext_whitelist` 判定，默认条目 `/playground/**` 强制明文——明文请求放行（不受 none 门控）、其上的信封请求拒绝、响应保持明文

## 生产关闭

1. 移除 [registerPlayground](playground.go) 的注册调用（internal/server/http.go）
2. 删除默认白名单条目 `/playground/**`（[configs/kratos_template_name.yaml](../../configs/kratos_template_name.yaml) 与 [internal/config](../config/config.go) 的 `defaultConfig` 两处）
