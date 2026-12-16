package server

import (
	"github.com/go-kratos/kratos/v3/transport/http"

	cryptov1 "kratos_template/api/crypto/v1"
	v1 "kratos_template/api/ping/v1"
	"kratos_template/internal/conf"
	"kratos_template/internal/middleware"
	"kratos_template/internal/service"
)

// NewHTTPServer 创建 kratos HTTP 服务器并注册服务（路由由 api proto 的
// google.api.http 注解生成），中间件与 gRPC 服务器共用同一套 transport middleware。
// crypto 提供 header 信封的请求/响应/错误编码钩子：body 解码（RequestDecoder，
// ctx.Bind 路径）与查询参数解码（RequestQueryDecoder，ctx.BindQuery 路径，GET
// 无 body 请求由此验证信封）两条路径共用同一验证管道；transport middleware
// 收到的 req 已完成解码，报文级加解密须挂在编码钩子上。
func NewHTTPServer(c *conf.Server, auth *middleware.Authenticator, tp *middleware.TrustedProxy, crypto *middleware.Crypto, svc *service.PingService, cryptoSvc *service.CryptoService) *http.Server {
	var opts = []http.ServerOption{
		http.Middleware(
			middleware.Recovery(),
			middleware.TraceId(tp),
			middleware.ClientIp(tp),
			middleware.AccessLog(),
			auth.Middleware(),
		),
		http.RequestDecoder(crypto.RequestDecoder()),
		http.RequestQueryDecoder(crypto.QueryDecoder()),
		http.ResponseEncoder(crypto.ResponseEncoder()),
		http.ErrorEncoder(crypto.ErrorEncoder()),
	}
	if c.GetHttp().GetNetwork() != "" {
		opts = append(opts, http.Network(c.GetHttp().GetNetwork()))
	}
	if c.GetHttp().GetAddr() != "" {
		opts = append(opts, http.Address(c.GetHttp().GetAddr()))
	}
	if c.GetHttp().GetTimeout() != nil {
		opts = append(opts, http.Timeout(c.GetHttp().GetTimeout().AsDuration()))
	}
	srv := http.NewServer(opts...)
	v1.RegisterPingServiceHTTPServer(srv, svc)
	cryptov1.RegisterCryptoServiceHTTPServer(srv, cryptoSvc)
	registerPlayground(srv, crypto)
	return srv
}
