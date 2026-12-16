package middleware

import (
	"context"
	"strings"
	"sync/atomic"

	"github.com/go-kratos/kratos/v3/middleware"
	"github.com/go-kratos/kratos/v3/transport"
	khttp "github.com/go-kratos/kratos/v3/transport/http"
	"github.com/google/wire"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	"kratos_template/internal/conf"
	"kratos_template/internal/config"
	"kratos_template/internal/errors"
	"kratos_template/internal/logger"
	"kratos_template/pkg/safe"
)

// ProviderSet wire 依赖注入集合。
var ProviderSet = wire.NewSet(NewAuthenticator, NewTrustedProxy, NewCrypto)

const (
	// AuthorizationHeader 认证请求头。
	AuthorizationHeader = "Authorization"
	// BearerPrefix Bearer 凭证前缀（OAuth 2.0 惯例：Authorization: Bearer <token>）。
	BearerPrefix = "Bearer "
)

// authState 编译后的认证状态：原始配置快照（proto.Equal 判变）+ 编译结果。
// 经 atomic.Pointer 原子替换实现热更新，请求路径无锁读取。
type authState struct {
	conf     *conf.Server_Auth   // 当前配置快照，用于热更新判变
	exact    map[string]struct{} // 精确匹配白名单，O(1) 判定
	prefixes []string            // 去掉 /** 后缀的前缀条目；"/**" 编译为空前缀，命中一切路径（全局放行）
	enabled  bool                // 认证开关
}

// newAuthState 编译认证配置：白名单以 /** 结尾的条目转为前缀匹配（"/**"
// 编译为空前缀，语义为全局放行），其余入精确 map；空串条目为无效配置，编译时丢弃。
func newAuthState(c *conf.Server_Auth) *authState {
	s := &authState{
		conf:    c,
		enabled: c.GetEnabled(),
		exact:   make(map[string]struct{}),
	}
	for _, p := range c.GetWhitelist() {
		if p == "" {
			continue
		}
		if before, ok := strings.CutSuffix(p, "/**"); ok {
			s.prefixes = append(s.prefixes, before)
		} else {
			s.exact[p] = struct{}{}
		}
	}
	return s
}

// allow 判断路径是否命中白名单：先精确 O(1)，再前缀扫描；
// 前缀命中要求完全等于前缀或位于前缀的 / 子路径下（避免 /v1 误匹配 /v1foo）。
func (s *authState) allow(path string) bool {
	if path == "" {
		return false
	}
	if _, ok := s.exact[path]; ok {
		return true
	}
	for _, p := range s.prefixes {
		if path == p || strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	return false
}

// Authenticator 认证组件：持有编译后的认证配置与内存 token 容器，
// HTTP 与 gRPC 服务器共用同一实例（token 与白名单跨协议一致）。
type Authenticator struct {
	state  atomic.Pointer[authState]
	tokens *TokenStore
}

// NewAuthenticator 创建认证组件（wire provider）：先以当前配置初始生效，
// 再按消费者标准模式订阅 server 配置节热更新（回调内仅 auth 子节真正变化时原子替换）。
func NewAuthenticator(m *config.Manager) *Authenticator {
	a := &Authenticator{tokens: NewTokenStore()}
	a.apply(m.Get().GetServer().GetAuth())
	m.Subscribe("server", func(bc *conf.Bootstrap) {
		a.apply(bc.GetServer().GetAuth())
	})
	return a
}

// apply 应用认证配置：配置快照未变化时跳过，避免无谓的白名单重建。
func (a *Authenticator) apply(c *conf.Server_Auth) {
	if cur := a.state.Load(); cur != nil && proto.Equal(cur.conf, c) {
		return
	}
	a.state.Store(newAuthState(c))
}

// Middleware 返回认证中间件：开关关闭或命中白名单（HTTP path / gRPC operation）
// 时直接放行，否则校验 Authorization: Bearer <token>，未认证返回 401；
// 请求携带的 Bearer token 一经提取即写入 context 透传（GetAccessToken 读取），
// 命中白名单但携带 token 的请求同样可见；校验失败记录 auth_rejected 详细日志。
func (a *Authenticator) Middleware() middleware.Middleware {
	return func(handler middleware.Handler) middleware.Handler {
		return func(ctx context.Context, req any) (any, error) {
			token := bearerToken(ctx)
			if token != "" {
				ctx = context.WithValue(ctx, accessTokenKey, token)
			}
			s := a.state.Load()
			if !s.enabled || a.allow(ctx, s) || a.tokens.Valid(token) {
				return handler(ctx, req)
			}
			logger.WarnCtx(ctx, "auth_rejected", rejectFields(ctx, token)...)
			return nil, errors.ErrUnauthorized
		}
	}
}

// rejectFields 构造认证失败的详细日志字段：拒绝原因、请求标识
// （operation / client_ip / method / path）与脱敏后的 token（safe.MaskString4
// 掩码 + 长度，避免完整凭证进入日志）。拒绝原因区分三类：
//   - missing_authorization：未携带 Authorization 头
//   - malformed_authorization：携带了 Authorization 头但非 Bearer 格式（含空 token）
//   - invalid_token：Bearer token 不在容器中或已过期
func rejectFields(ctx context.Context, token string) []zap.Field {
	fields := []zap.Field{zap.String("reason", rejectReason(ctx, token))}
	if tr, ok := transport.FromServerContext(ctx); ok {
		fields = append(fields, zap.String("operation", tr.Operation()))
	}
	if ip := GetClientIp(ctx); ip != "" {
		fields = append(fields, zap.String("client_ip", ip))
	}
	if r, ok := khttp.RequestFromServerContext(ctx); ok {
		fields = append(fields, zap.String("method", r.Method), zap.String("path", r.URL.Path))
	}
	if token != "" {
		fields = append(fields, zap.String("token_mask", safe.MaskString4(token, 8, 0)), zap.Int("token_len", len(token)))
	}
	return fields
}

// rejectReason 判定认证失败的拒绝原因。
func rejectReason(ctx context.Context, token string) string {
	if token != "" {
		return "invalid_token"
	}
	if tr, ok := transport.FromServerContext(ctx); ok {
		if h := tr.RequestHeader().Get(AuthorizationHeader); h != "" {
			return "malformed_authorization"
		}
	}
	return "missing_authorization"
}

// GetAccessToken 从 context 读取请求携带的 Bearer token，未经认证中间件
// 或请求未携带时返回空串。
func GetAccessToken(ctx context.Context) string {
	if token, ok := ctx.Value(accessTokenKey).(string); ok {
		return token
	}
	return ""
}

// allow 判断当前请求是否命中白名单：先对 operation（HTTP 场景为 proto 注解
// 生成的 operation，gRPC 场景为完整方法路径）判定，再对 HTTP 请求路径判定。
func (a *Authenticator) allow(ctx context.Context, s *authState) bool {
	if tr, ok := transport.FromServerContext(ctx); ok && s.allow(tr.Operation()) {
		return true
	}
	if r, ok := khttp.RequestFromServerContext(ctx); ok {
		return s.allow(r.URL.Path)
	}
	return false
}

// bearerToken 从请求中提取 Bearer token，格式不符或缺失时返回空串。
func bearerToken(ctx context.Context) string {
	if tr, ok := transport.FromServerContext(ctx); ok {
		if h := tr.RequestHeader().Get(AuthorizationHeader); strings.HasPrefix(h, BearerPrefix) {
			return strings.TrimPrefix(h, BearerPrefix)
		}
	}
	return ""
}
