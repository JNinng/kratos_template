package logger

import (
	"context"
	"log/slog"
	"strings"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// zapSlogHandler 将 slog 日志桥接到 zap（kratos v3 日志体系基于 log/slog）。
// 属性经 slog.Value 类型分发转为 zap.String()/zap.Int64() 等强类型字段。
type zapSlogHandler struct {
	l      *zap.Logger
	attrs  []slog.Attr // WithAttrs 已加组前缀的属性
	groups []string    // WithGroup 累积的组名，作为键前缀
}

var _ slog.Handler = (*zapSlogHandler)(nil)

// slogCallerSkip slog 桥接路径的调用栈偏移，使 caller 指向业务调用代码而非桥接层：
// 业务代码 → kratoslog.Info → kratos log() → contextHandler.Handle → zapSlogHandler.Handle
// （经 slog.Logger 直调的帧深一致）。
const slogCallerSkip = 4

// AsSlogHandler 将 zap 实例适配为 slog.Handler（caller 已带桥接层偏移），
// 供 kratoslog.NewLogger 组装为 kratos 默认日志；级别过滤由 zap core 统一控制。
func AsSlogHandler(l *zap.Logger) slog.Handler {
	return &zapSlogHandler{
		l: l.WithOptions(zap.AddCallerSkip(slogCallerSkip)),
	}
}

// AsSlog 将 zap 实例适配为 *slog.Logger（独立使用，不经 kratos 组装）。
func AsSlog(l *zap.Logger) *slog.Logger {
	return slog.New(AsSlogHandler(l))
}

// Enabled 委托给 zap core 的级别判断。
func (h *zapSlogHandler) Enabled(_ context.Context, level slog.Level) bool {
	return h.l.Core().Enabled(slogToZapLevel(level))
}

// Handle 记录一条 slog 日志到 zap。
func (h *zapSlogHandler) Handle(_ context.Context, r slog.Record) error {
	fields := make([]zap.Field, 0, len(h.attrs)+r.NumAttrs())
	prefix := h.keyPrefix()
	for _, a := range h.attrs {
		fields = appendAttrFields(fields, prefix, a)
	}
	r.Attrs(func(a slog.Attr) bool {
		fields = appendAttrFields(fields, prefix, a)
		return true
	})
	h.l.Log(slogToZapLevel(r.Level), r.Message, fields...)
	return nil
}

// WithAttrs 返回携带额外属性的新 handler。
func (h *zapSlogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	prefix := h.keyPrefix()
	added := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		if a.Key == "" {
			continue
		}
		added[i] = slog.Attr{Key: prefix + a.Key, Value: a.Value}
	}
	return &zapSlogHandler{l: h.l, attrs: append(h.attrs, added...), groups: h.groups}
}

// WithGroup 返回带组名前缀的新 handler（zap 无分组概念，以键前缀模拟）。
func (h *zapSlogHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	next := &zapSlogHandler{l: h.l, attrs: h.attrs}
	next.groups = append(next.groups, h.groups...)
	next.groups = append(next.groups, name)
	return next
}

// keyPrefix 返回当前组名的键前缀，如 "grp1.grp2."；无组时为空。
func (h *zapSlogHandler) keyPrefix() string {
	if len(h.groups) == 0 {
		return ""
	}
	return strings.Join(h.groups, ".") + "."
}

// appendAttrFields 将 slog 属性转为强类型 zap 字段追加到 dst，
// prefix 为组名前缀；组属性扁平化展开为带前缀的键。
func appendAttrFields(dst []zap.Field, prefix string, a slog.Attr) []zap.Field {
	key := prefix + a.Key
	v := a.Value.Resolve()
	switch v.Kind() {
	case slog.KindString:
		return append(dst, zap.String(key, v.String()))
	case slog.KindInt64:
		return append(dst, zap.Int64(key, v.Int64()))
	case slog.KindBool:
		return append(dst, zap.Bool(key, v.Bool()))
	case slog.KindFloat64:
		return append(dst, zap.Float64(key, v.Float64()))
	case slog.KindDuration:
		return append(dst, zap.Duration(key, v.Duration()))
	case slog.KindTime:
		return append(dst, zap.Time(key, v.Time()))
	case slog.KindGroup:
		for _, ga := range v.Group() {
			dst = appendAttrFields(dst, key+".", ga)
		}
		return dst
	default:
		return append(dst, zap.Any(key, v.Any()))
	}
}

// slogToZapLevel 将 slog 级别映射为 zap 级别。
func slogToZapLevel(l slog.Level) zapcore.Level {
	switch {
	case l < slog.LevelInfo:
		return zapcore.DebugLevel
	case l < slog.LevelWarn:
		return zapcore.InfoLevel
	case l < slog.LevelError:
		return zapcore.WarnLevel
	default:
		return zapcore.ErrorLevel
	}
}
