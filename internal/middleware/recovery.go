package middleware

import (
	"context"
	"log/slog"

	"github.com/go-kratos/kratos/v3/middleware"
	"github.com/go-kratos/kratos/v3/middleware/recovery"
	"go.uber.org/zap"

	"kratos_template/internal/logger"
)

// Recovery 统一异常捕获中间件（基于 kratos recovery，HTTP 与 gRPC 共用）：
// 记录 panic 值与堆栈，返回统一 500 错误（kratos 标准错误格式）。
func Recovery() middleware.Middleware {
	return recovery.Recovery(
		// kratos 默认经 slog.Default() 记录 panic，改由下方 zap handler 承接，避免重复输出
		recovery.WithLogger(slog.New(slog.DiscardHandler)),
		recovery.WithHandler(func(ctx context.Context, req, err any) error {
			logger.ErrorCtx(ctx, "unexpected_panic_caught",
				zap.Any("panic_value", err),
				zap.Any("request", req),
				zap.Stack("stack"),
			)
			return recovery.ErrUnknownRequest
		}),
	)
}
