package middleware

import (
	"context"
	"time"

	"github.com/go-kratos/kratos/v3/errors"
	"github.com/go-kratos/kratos/v3/middleware"
	"github.com/go-kratos/kratos/v3/transport"
	khttp "github.com/go-kratos/kratos/v3/transport/http"
	"go.uber.org/zap"

	"kratos_template/internal/logger"
)

// AccessLog 访问日志中间件（HTTP 与 gRPC 共用，消息名按协议区分
// http_access / grpc_access）：记录 operation / method / path / client_ip /
// status / cost 等字段，trace_id 经 logger.*Ctx 从 ctx 的 SpanContext 自动注入。
//
// 注意：kratos 的响应编码发生在中间件链返回之后，此处无法读取真实响应码，
// status 由返回 error 推导（成功 200，失败取 kratos error 的 HTTP Code）。
func AccessLog() middleware.Middleware {
	return func(handler middleware.Handler) middleware.Handler {
		return func(ctx context.Context, req any) (any, error) {
			start := time.Now()
			reply, err := handler(ctx, req)

			fields := []zap.Field{zap.Duration("cost", time.Since(start))}
			msg := "access"
			if tr, ok := transport.FromServerContext(ctx); ok {
				fields = append(fields, zap.String("operation", tr.Operation()))
				if tr.Kind() == transport.KindGRPC {
					msg = "grpc_access"
				} else {
					msg = "http_access"
				}
			}
			if ip := GetClientIp(ctx); ip != "" {
				fields = append(fields, zap.String("client_ip", ip))
			}
			if r, ok := khttp.RequestFromServerContext(ctx); ok {
				fields = append(fields, zap.String("method", r.Method), zap.String("path", r.URL.Path))
			}
			status := 200
			if err != nil {
				status = int(errors.FromError(err).Code)
				fields = append(fields, zap.Error(err))
			}
			fields = append(fields, zap.Int("status", status))

			logger.InfoCtx(ctx, msg, fields...)
			return reply, err
		}
	}
}
