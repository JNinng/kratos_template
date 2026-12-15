# pkg/crypto

信封（envelope）加解密协议原语：RSA-OAEP-SHA256（密钥分发）+ HMAC-SHA256（完整性 / 防重放）+ AES-256-GCM（内容加密）。

纯协议实现，不含策略——算法白名单、明文门控、密钥环配置由上层 [internal/middleware](../../internal/middleware/README.md) 按配置执行。

## 两种信封形态

- **HTTP header 信封**（[header.go](header.go)）：信封材料进 `X-Envelope-*` 请求 header，body 只留数据密文（POST）或为空（GET）。判定规则：存在任一 `X-Envelope-*` header 即信封请求；必需集按方法定（GET/HEAD 不发 iv，出现即非法）。
- **body 信封**（[envelope.go](envelope.go)）：整体封装为 JSON（gRPC 请求与 HTTP/gRPC 全部响应），业务 proto 无需改动：

```json
{
  "algorithm":     "aes-256-gcm",     // 对称算法（none = 已验签明文形态）
  "key_algorithm": "rsa-oaep-sha256", // 非对称算法（密钥分发）
  "key_id":        "k2026",           // 服务端按此选私钥
  "iv":            "base64(12B)",     // AES-GCM nonce
  "timestamp":     1760000000,        // Unix 秒，防重放窗口内有效
  "signature":     "base64",          // HMAC-SHA256(kD 请求侧 / kE 响应侧)
  "key_cipher":    "base64",          // RSA-OAEP(JSON{"d":kD,"e":kE})，一次分发两把
  "ciphertext":    "base64"           // AES-256-GCM 密文
}
```

签名串（canonical string，两侧独立重建后比对）：

- HTTP 请求：`method|path|query|iv|timestamp|payload_hash`；query 两侧均须先经 [CanonicalQuery](header.go) 规范化（key/value 升序），不能直接用 RawQuery 原样
- gRPC 请求 / 响应：`algorithm|key_algorithm|key_id|iv|timestamp|ciphertext`（响应侧 key_* 为空）

## 服务端验证顺序

时间戳窗口（防重放）→ key_id 选钥 → 非对称算法配对（信封 key_algorithm 须与密钥条目严格一致，防借壳）→ RSA 解出 kD/kE → HMAC 验签 → AES-GCM 解密。

## 密钥环与轮换

[KeyRing](envelope.go) 持有多对密钥：第一个加载成功的条目为主密钥（公钥签发用），其余仅解密（轮换期旧密钥）；条目 `algorithm` 与私钥配对（缺省 rsa-oaep-sha256）。

客户端接入流程（每请求）：

1. `GET /v1/crypto/key` 取公钥，按实际调用的协议取对应链路密钥集（HTTP 与 gRPC 完全独立），选 `primary: true` 条目
2. 随机生成 kD / kE（各 32 字节）→ AES-256-GCM(kD) 加密请求体 → RSA 公钥加密 `JSON{"d":kD,"e":kE}` → HMAC 签名
3. 材料进 header（HTTP）或整体封装 body（gRPC）；响应用 kE 解密（响应恒为 body 信封）

构造 / 解封入口：`SignHeaderEnvelope` / `OpenHeaderEnvelope`（HTTP 请求）、`SealResponseEnvelope` / `OpenResponseEnvelope`（响应）、`NewKeyRing` / `NewKeyPair`。

## 算法能力

[SupportedAsymmetricAlgorithms](envelope.go) / `SupportedSymmetricAlgorithms` 为代码硬编码能力清单（不受配置启停影响）；新增算法（如 sm2，需引入国密库）在此追加并实现原语后，keygen 子命令、体验页与配置白名单自动跟随。
