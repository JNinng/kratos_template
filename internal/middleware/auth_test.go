package middleware

import (
	"context"
	stderrors "errors"
	"net/http"
	"net/url"
	"testing"

	"github.com/go-kratos/kratos/v3/transport"

	"kratos_template/internal/conf"
	apperrors "kratos_template/internal/errors"
)

func TestNewAuthState(t *testing.T) {
	tests := []struct {
		name      string
		whitelist []string
		path      string
		allow     bool
	}{
		// 精确匹配
		{"精确命中", []string{"/v1/ping"}, "/v1/ping", true},
		{"精确不命中", []string{"/v1/ping"}, "/v1/pingx", false},
		{"精确条目不前缀扩散", []string{"/v1/ping"}, "/v1/ping/child", false},
		// /** 前缀匹配
		{"前缀命中子路径", []string{"/api/**"}, "/api/foo", true},
		{"前缀命中自身", []string{"/api/**"}, "/api", true},
		{"前缀命中斜杠结尾", []string{"/api/**"}, "/api/", true},
		{"前缀不误匹配兄弟串", []string{"/api/**"}, "/apixyz", false},
		{"前缀不命中其他路径", []string{"/api/**"}, "/other/foo", false},
		// /** 全局放行
		{"/** 全局放行", []string{"/**"}, "/any/path", true},
		// 无效条目
		{"空串条目不影响判定", []string{""}, "/v1/ping", false},
		{"混合条目", []string{"", "/a/**", "/b"}, "/a/x", true},
		{"混合条目精确", []string{"", "/a/**", "/b"}, "/b", true},
		{"混合条目不命中", []string{"", "/a/**", "/b"}, "/c", false},
		// 边界
		{"空路径不命中", []string{"/**"}, "", false},
		{"空白名单不命中", nil, "/v1/ping", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newAuthState(&conf.Server_Auth{Whitelist: tt.whitelist})
			if got := s.allow(tt.path); got != tt.allow {
				t.Errorf("allow(%q) with whitelist %v = %v, want %v", tt.path, tt.whitelist, got, tt.allow)
			}
		})
	}
}

func TestNewAuthStateFiltersEmpty(t *testing.T) {
	s := newAuthState(&conf.Server_Auth{Whitelist: []string{""}})
	if len(s.exact) != 0 {
		t.Errorf("空串条目应被丢弃，exact = %v", s.exact)
	}
}

// fakeHeader / fakeTransport 伪造 kratos transport（含 khttp.Transporter 的
// Request 方法），供直调认证中间件测试。
type fakeHeader map[string]string

func (h fakeHeader) Get(key string) string      { return h[key] }
func (h fakeHeader) Set(key, val string)        { h[key] = val }
func (h fakeHeader) Add(key, val string)        { h[key] = val }
func (h fakeHeader) Keys() []string             { return nil }
func (h fakeHeader) Values(key string) []string { return nil }

type fakeTransport struct {
	operation string
	path      string
	header    fakeHeader
}

func (t *fakeTransport) Kind() transport.Kind            { return transport.KindHTTP }
func (t *fakeTransport) Endpoint() string                { return "" }
func (t *fakeTransport) Operation() string               { return t.operation }
func (t *fakeTransport) RequestHeader() transport.Header { return t.header }
func (t *fakeTransport) ReplyHeader() transport.Header   { return fakeHeader{} }
func (t *fakeTransport) Request() *http.Request {
	return &http.Request{Method: "GET", URL: &url.URL{Path: t.path}, RemoteAddr: "127.0.0.1:10000"}
}
func (t *fakeTransport) PathTemplate() string { return "" }

// newTestAuthenticator 构造带指定认证配置的 Authenticator（跳过 config.Manager 订阅）。
func newTestAuthenticator(c *conf.Server_Auth) *Authenticator {
	a := &Authenticator{tokens: NewTokenStore()}
	a.state.Store(newAuthState(c))
	return a
}

// callMiddleware 携带伪造请求直调认证中间件，返回业务 handler 内经
// GetAccessToken 读取的 token；中间件返回错误时 token 为空串。
func callMiddleware(a *Authenticator, operation, path string, header fakeHeader) (string, error) {
	tr := &fakeTransport{operation: operation, path: path, header: header}
	ctx := transport.NewServerContext(context.Background(), tr)
	handler := func(ctx context.Context, req any) (any, error) {
		return GetAccessToken(ctx), nil
	}
	resp, err := a.Middleware()(handler)(ctx, nil)
	if err != nil {
		return "", err
	}
	return resp.(string), nil
}

func TestMiddlewareTokenPassthrough(t *testing.T) {
	tests := []struct {
		name      string
		conf      *conf.Server_Auth
		operation string
		path      string
		header    fakeHeader
		wantToken string
		wantErr   bool
	}{
		{
			name:      "白名单命中且携带 token：透传",
			conf:      &conf.Server_Auth{Enabled: true, Whitelist: []string{"/v1/**"}},
			operation: "/ping.v1.PingService/Ping",
			path:      "/v1/ping",
			header:    fakeHeader{"Authorization": "Bearer abc"},
			wantToken: "abc",
		},
		{
			name:      "非白名单且 token 有效：透传并放行",
			conf:      &conf.Server_Auth{Enabled: true, Whitelist: []string{"/v1/**"}},
			operation: "/ping.v1.PingService/Ping",
			path:      "/other",
			header:    fakeHeader{"Authorization": "Bearer test"},
			wantToken: "test",
		},
		{
			name:      "非白名单且 token 无效：401",
			conf:      &conf.Server_Auth{Enabled: true, Whitelist: []string{"/v1/**"}},
			operation: "/ping.v1.PingService/Ping",
			path:      "/other",
			header:    fakeHeader{"Authorization": "Bearer wrong"},
			wantToken: "",
			wantErr:   true,
		},
		{
			name:      "开关关闭但携带 token：仍透传",
			conf:      &conf.Server_Auth{Enabled: false, Whitelist: []string{"/v1/**"}},
			operation: "/ping.v1.PingService/Ping",
			path:      "/v1/ping",
			header:    fakeHeader{"Authorization": "Bearer abc"},
			wantToken: "abc",
		},
		{
			name:      "未携带 token：context 中为空串",
			conf:      &conf.Server_Auth{Enabled: true, Whitelist: []string{"/v1/**"}},
			operation: "/ping.v1.PingService/Ping",
			path:      "/v1/ping",
			header:    fakeHeader{},
			wantToken: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token, err := callMiddleware(newTestAuthenticator(tt.conf), tt.operation, tt.path, tt.header)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr = %v", err, tt.wantErr)
			}
			if tt.wantErr {
				if !stderrors.Is(err, apperrors.ErrUnauthorized) {
					t.Fatalf("err = %v, want ErrUnauthorized", err)
				}
				return
			}
			if token != tt.wantToken {
				t.Errorf("GetAccessToken(ctx) = %q, want %q", token, tt.wantToken)
			}
		})
	}
}
