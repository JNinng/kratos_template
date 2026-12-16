// Package datalog 独立的数据日志包，对应配置节 data_log。
//
// 实例构建复用 logger.New，包级调用方式与 logger 一致：
//
//	datalog.Debug(msg, zap.String("k", "v"))
//	datalog.Info(msg, zap.Int64("n", 1))
package datalog

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"google.golang.org/protobuf/proto"

	"kratos_template/internal/conf"
	"kratos_template/internal/logger"
)

// Log 数据日志原始实例，对应配置节 data_log；供 With 派生等使用。
var Log atomic.Pointer[zap.Logger]

// direct 包级直调克隆实例（带 AddCallerSkip），高频路径复用，
// 避免每次调用都 clone logger；随实例替换同步刷新。
var direct atomic.Pointer[zap.Logger]

// callerSkipDirect 包级直调封装函数的调用栈偏移：跳过封装帧，
// 使 caller 字段指向业务调用代码而非本包封装函数。
const callerSkipDirect = 1

var (
	// stateMu 保护已应用的配置与文件句柄。
	stateMu sync.Mutex
	// last 上一次应用到实例的配置，用于变更检测。
	last *conf.Log
	// closer 当前实例的文件句柄（轮转日志），纯控制台输出时为 nil。
	closer io.Closer
)

func init() {
	setInstance(logger.Default("data_log"))
}

// setInstance 原子替换原始实例，并同步刷新直调克隆。
func setInstance(l *zap.Logger) {
	Log.Store(l)
	direct.Store(l.WithOptions(zap.AddCallerSkip(callerSkipDirect)))
}

// Update 按配置更新数据日志实例：配置真正变更时重建并原子替换，
// 未定义（nil）或未变更的保持不变。
func Update(cfg *conf.Log) error {
	stateMu.Lock()
	defer stateMu.Unlock()

	if cfg == nil || proto.Equal(cfg, last) {
		return nil
	}
	l, c, err := logger.New("data_log", cfg)
	if err != nil {
		return fmt.Errorf("update data_log instance: %w", err)
	}
	old := Log.Load()
	oldCloser := closer
	setInstance(l)
	closer = c
	last = proto.Clone(cfg).(*conf.Log)
	_ = old.Sync()
	if oldCloser != nil {
		_ = oldCloser.Close()
	}
	return nil
}

// Close 同步并释放实例的文件句柄。
func Close() error {
	stateMu.Lock()
	defer stateMu.Unlock()

	var errs []error
	if l := Log.Load(); l != nil {
		_ = l.Sync()
	}
	if closer != nil {
		errs = append(errs, closer.Close())
	}
	return errors.Join(errs...)
}

func L() *zap.Logger {
	return direct.Load()
}

// Check 返回用于延迟写字段的 CheckedEntry（级别未开启时为 nil）。
// 高频/高开销路径用它跳过字段构造，避免级别关闭时的无效分配：
//
//	if ce := logger.Check(zapcore.DebugLevel, "msg"); ce != nil {
//	    ce.Write(zap.String("k", "v"))
//	}
func Check(lvl zapcore.Level, msg string) *zapcore.CheckedEntry {
	return direct.Load().Check(lvl, msg)
}

// Debug 记录 debug 级日志。
func Debug(msg string, fields ...zap.Field) {
	direct.Load().Debug(msg, fields...)
}

// Info 记录 info 级日志。
func Info(msg string, fields ...zap.Field) {
	direct.Load().Info(msg, fields...)
}

// Warn 记录 warn 级日志。
func Warn(msg string, fields ...zap.Field) {
	direct.Load().Warn(msg, fields...)
}

// Error 记录 error 级日志。
func Error(msg string, fields ...zap.Field) {
	direct.Load().Error(msg, fields...)
}

// DebugCtx 同 Debug，并从 ctx 注入 otel 追踪字段（复用 logger.OtelFields）。
func DebugCtx(ctx context.Context, msg string, fields ...zap.Field) {
	direct.Load().Debug(msg, append(logger.OtelFields(ctx), fields...)...)
}

// InfoCtx 同 Info，并从 ctx 注入 otel 追踪字段。
func InfoCtx(ctx context.Context, msg string, fields ...zap.Field) {
	direct.Load().Info(msg, append(logger.OtelFields(ctx), fields...)...)
}

// WarnCtx 同 Warn，并从 ctx 注入 otel 追踪字段。
func WarnCtx(ctx context.Context, msg string, fields ...zap.Field) {
	direct.Load().Warn(msg, append(logger.OtelFields(ctx), fields...)...)
}

// ErrorCtx 同 Error，并从 ctx 注入 otel 追踪字段。
func ErrorCtx(ctx context.Context, msg string, fields ...zap.Field) {
	direct.Load().Error(msg, append(logger.OtelFields(ctx), fields...)...)
}
