package middleware

import (
	"context"
	"net"

	"github.com/go-kratos/kratos/v3/middleware"
	khttp "github.com/go-kratos/kratos/v3/transport/http"
)

// ClientIp 解析客户端 IP 中间件（HTTP 与 gRPC 共用）：直连对端为可信代理
// （TrustedProxy，列表为空默认全信任）时优先采信 X-Real-Ip 请求头（仅 HTTP，
// 值非法时回退对端 IP），否则以及对端不可信时取对端 IP，写入 context。
func ClientIp(tp *TrustedProxy) middleware.Middleware {
	return func(handler middleware.Handler) middleware.Handler {
		return func(ctx context.Context, req any) (any, error) {
			ip := ""
			if tp.Trusted(ctx) {
				if r, ok := khttp.RequestFromServerContext(ctx); ok {
					if h := r.Header.Get("X-Real-Ip"); h != "" && net.ParseIP(h) != nil {
						ip = h
					}
				}
			}
			if ip == "" {
				if remoteAddr := peerAddr(ctx); remoteAddr != "" {
					// RemoteAddr 极端情况不含端口（如 unix socket），SplitHostPort
					// 失败时回退原值，避免 client_ip 缺失
					if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
						ip = host
					} else {
						ip = remoteAddr
					}
				}
			}
			ctx = context.WithValue(ctx, clientIpKey, ip)
			return handler(ctx, req)
		}
	}
}

// GetClientIp 从 context 读取客户端 IP，未经过 ClientIp 中间件时返回空串。
func GetClientIp(ctx context.Context) string {
	if ip, ok := ctx.Value(clientIpKey).(string); ok {
		return ip
	}
	return ""
}
