package middleware

import (
	"context"

	"github.com/go-kratos/kratos/v3/middleware"
	"github.com/go-kratos/kratos/v3/transport"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"kratos_template/pkg/id"
)

const (
	TraceIdHeader   = "X-Trace-ID"
	RequestIdHeader = "X-Request-ID"
)

// propagator W3C TraceContext 传播器（traceparent 头）。
// 注意：otel.GetTextMapPropagator() 未显式设置时返回 No-Op，不能直接用。
var propagator = propagation.TraceContext{}

// headerCarrier 将 kratos transport Header 适配为 otel TextMapCarrier，
// 请求头与响应头（metadata.MD / http.Header）均可承载。
type headerCarrier struct{ h transport.Header }

func (c headerCarrier) Get(key string) string { return c.h.Get(key) }
func (c headerCarrier) Set(key, val string)   { c.h.Set(key, val) }
func (c headerCarrier) Keys() []string        { return c.h.Keys() }

// TraceId 对接 otel 的请求追踪中间件（HTTP 与 gRPC 共用）：
//  1. 直连对端为可信代理（TrustedProxy，列表为空默认全信任）时，从 traceparent
//     请求头提取上游 SpanContext：有效时沿用其 TraceID 并生成新的 SpanID
//     （本服务节点位置）；不可信来源忽略上游 traceparent，均回退生成新的
//     TraceID/SpanID（均为 W3C 格式）
//  2. SpanContext 注入 request context，业务与下游日志经
//     trace.SpanContextFromContext(ctx) / logger.*Ctx 获取
//  3. Inject 写回 traceparent 响应头供下游延续同一 trace，并设置 X-Trace-ID /
//     X-Request-ID（仅可信来源回显请求携带的 X-Request-ID，防止不可信方注入）
func TraceId(tp *TrustedProxy) middleware.Middleware {
	return func(handler middleware.Handler) middleware.Handler {
		return func(ctx context.Context, req any) (any, error) {
			if tr, ok := transport.FromServerContext(ctx); ok {
				trusted := tp.Trusted(ctx)
				var upstream trace.SpanContext
				if trusted {
					ctx = propagator.Extract(ctx, headerCarrier{tr.RequestHeader()})
					upstream = trace.SpanContextFromContext(ctx)
				}

				traceId, flags := id.NewTraceID(), trace.FlagsSampled
				if upstream.IsValid() {
					traceId, flags = upstream.TraceID(), upstream.TraceFlags()
				}
				sc := trace.NewSpanContext(trace.SpanContextConfig{
					TraceID:    traceId,
					SpanID:     id.NewSpanID(),
					TraceFlags: flags,
				})
				ctx = trace.ContextWithSpanContext(ctx, sc)

				// 写回响应头，供下游延续同一 trace
				propagator.Inject(ctx, headerCarrier{tr.ReplyHeader()})
				tr.ReplyHeader().Set(TraceIdHeader, traceId.String())
				requestId := ""
				if trusted {
					requestId = tr.RequestHeader().Get(RequestIdHeader)
				}
				if requestId == "" {
					requestId = traceId.String()
				}
				tr.ReplyHeader().Set(RequestIdHeader, requestId)
			}
			return handler(ctx, req)
		}
	}
}
