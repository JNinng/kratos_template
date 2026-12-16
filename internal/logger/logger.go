// Package logger 封装 zap：由配置独立构建日志实例（支持多个实例），
// 并提供包级日志变量与配置热更新（整体重建后原子替换）。
//
// 日志调用推崇 zap.String() 等强类型字段风格，直接使用原生 *zap.Logger，
// 不使用 SugaredLogger。
//
// 包级日志实例与配置节的对应关系（新增实例时需在代码中显式适配）：
//   - Log 对应配置节 log
//   - data_log 为独立包 kratos_template/internal/datalog
package logger

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"

	"go.opentelemetry.io/otel/trace"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"google.golang.org/protobuf/proto"

	"kratos_template/internal/conf"
)

// Log 主日志原始实例，对应配置节 log；供 With 派生、AsSlog 桥接等使用。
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
	// lastLog 上一次应用到实例的配置，用于变更检测。
	lastLog *conf.Log
	// logCloser 当前实例的文件句柄（轮转日志），纯控制台输出时为 nil。
	logCloser io.Closer
)

func init() {
	setInstance(Default("log"))
}

// setInstance 原子替换原始实例，并同步刷新直调克隆。
func setInstance(l *zap.Logger) {
	Log.Store(l)
	direct.Store(l.WithOptions(zap.AddCallerSkip(callerSkipDirect)))
}

// Default 构建包级默认实例（控制台 info），保证配置加载前的调用安全。
func Default(name string) *zap.Logger {
	encoder, err := newEncoder("text")
	if err != nil {
		panic(err)
	}
	core := zapcore.NewCore(encoder, zapcore.Lock(os.Stdout), zapcore.InfoLevel)
	return zap.New(core, zap.AddCaller()).Named(name)
}

// New 由日志配置构建一个 zap.Logger 实例（独立封装，可构建任意多个实例）。
//
// name 用于实例标识（zap.Namer），会写入输出的 logger 字段；
// 返回的 io.Closer 用于实例重建或进程退出时释放文件句柄（如轮转日志文件），
// 纯控制台输出时为 nil。
func New(name string, cfg *conf.Log) (*zap.Logger, io.Closer, error) {
	core, closer, err := newCore(cfg)
	if err != nil {
		return nil, nil, err
	}
	l := zap.New(core,
		zap.AddCaller(),
		zap.AddStacktrace(zapcore.ErrorLevel),
	).Named(name)
	return l, closer, nil
}

// Update 按配置快照更新包级日志实例（log）：
// 配置真正变更时重建并原子替换，未定义（nil）或未变更的保持不变。
func Update(cfg *conf.Log) error {
	stateMu.Lock()
	defer stateMu.Unlock()

	var errs []error
	if cfg != nil && !proto.Equal(cfg, lastLog) {
		l, closer, err := New("log", cfg)
		if err != nil {
			errs = append(errs, fmt.Errorf("update log instance: %w", err))
		} else {
			old := Log.Load()
			oldCloser := logCloser
			setInstance(l)
			logCloser = closer
			lastLog = proto.Clone(cfg).(*conf.Log)
			_ = old.Sync()
			if oldCloser != nil {
				_ = oldCloser.Close()
			}
		}
	}
	return errors.Join(errs...)
}

// Close 同步并释放全部包级实例的文件句柄。
func Close() error {
	stateMu.Lock()
	defer stateMu.Unlock()

	var errs []error
	if l := Log.Load(); l != nil {
		_ = l.Sync()
	}
	if logCloser != nil {
		errs = append(errs, logCloser.Close())
	}
	return errors.Join(errs...)
}

// OtelFields 从 context 提取 otel SpanContext，返回关联的追踪字段
// （trace_id / span_id / trace_flags，otel 日志语义约定命名）；
// 无有效 SpanContext 时返回 nil。*Ctx 变体日志函数据此关联链路。
func OtelFields(ctx context.Context) []zap.Field {
	sc := trace.SpanContextFromContext(ctx)
	if !sc.IsValid() {
		return nil
	}
	return []zap.Field{
		zap.String("trace_id", sc.TraceID().String()),
		zap.String("span_id", sc.SpanID().String()),
		zap.String("trace_flags", sc.TraceFlags().String()),
	}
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

// Debug 记录 debug 级日志到主实例（对应配置节 log）。
func Debug(msg string, fields ...zap.Field) {
	direct.Load().Debug(msg, fields...)
}

// DebugCtx 同 Debug，并从 ctx 注入 otel 追踪字段。
func DebugCtx(ctx context.Context, msg string, fields ...zap.Field) {
	direct.Load().Debug(msg, append(OtelFields(ctx), fields...)...)
}

// Info 记录 info 级日志到主实例（对应配置节 log）。
func Info(msg string, fields ...zap.Field) {
	direct.Load().Info(msg, fields...)
}

// InfoCtx 同 Info，并从 ctx 注入 otel 追踪字段。
func InfoCtx(ctx context.Context, msg string, fields ...zap.Field) {
	direct.Load().Info(msg, append(OtelFields(ctx), fields...)...)
}

// Warn 记录 warn 级日志到主实例（对应配置节 log）。
func Warn(msg string, fields ...zap.Field) {
	direct.Load().Warn(msg, fields...)
}

// WarnCtx 同 Warn，并从 ctx 注入 otel 追踪字段。
func WarnCtx(ctx context.Context, msg string, fields ...zap.Field) {
	direct.Load().Warn(msg, append(OtelFields(ctx), fields...)...)
}

// Error 记录 error 级日志到主实例（对应配置节 log）。
func Error(msg string, fields ...zap.Field) {
	direct.Load().Error(msg, fields...)
}

// ErrorCtx 同 Error，并从 ctx 注入 otel 追踪字段。
func ErrorCtx(ctx context.Context, msg string, fields ...zap.Field) {
	direct.Load().Error(msg, append(OtelFields(ctx), fields...)...)
}
