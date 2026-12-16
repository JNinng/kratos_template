package server

import (
	"github.com/go-kratos/kratos/v3/transport/grpc"

	cryptov1 "kratos_template/api/crypto/v1"
	v1 "kratos_template/api/ping/v1"
	"kratos_template/internal/conf"
	"kratos_template/internal/middleware"
	"kratos_template/internal/service"
)

// NewGRPCServer 创建 kratos gRPC 服务器并注册服务，
// 中间件与 HTTP 服务器共用同一套 transport middleware。
// crypto.Middleware 负责 gRPC 明文白名单/none 门控与响应加密的密钥传递
// （codec 检测明文打标记、解出请求密钥后经 req 指针转移到 reply 指针，
// codec Marshal 时消费）。
func NewGRPCServer(c *conf.Server, auth *middleware.Authenticator, tp *middleware.TrustedProxy, crypto *middleware.Crypto, svc *service.PingService, cryptoSvc *service.CryptoService) *grpc.Server {
	var opts = []grpc.ServerOption{
		grpc.Middleware(
			middleware.Recovery(),
			middleware.TraceId(tp),
			middleware.ClientIp(tp),
			middleware.AccessLog(),
			auth.Middleware(),
			crypto.Middleware(),
		),
	}
	if c.GetGrpc().GetNetwork() != "" {
		opts = append(opts, grpc.Network(c.GetGrpc().GetNetwork()))
	}
	if c.GetGrpc().GetAddr() != "" {
		opts = append(opts, grpc.Address(c.GetGrpc().GetAddr()))
	}
	if c.GetGrpc().GetTimeout() != nil {
		opts = append(opts, grpc.Timeout(c.GetGrpc().GetTimeout().AsDuration()))
	}
	srv := grpc.NewServer(opts...)
	v1.RegisterPingServiceServer(srv, svc)
	cryptov1.RegisterCryptoServiceServer(srv, cryptoSvc)
	return srv
}
