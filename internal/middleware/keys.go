package middleware

// contextKey 私有 context 键类型，避免与其他包的键冲突。
type contextKey struct{}

// clientIpKey 客户端 IP 的 context 键。
var clientIpKey contextKey

// accessTokenKey Bearer token 的 context 键。
var accessTokenKey contextKey
