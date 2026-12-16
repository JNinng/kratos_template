package middleware

import (
	"context"
	"net"
	"strings"
	"sync/atomic"

	grpcpeer "google.golang.org/grpc/peer"
	"google.golang.org/protobuf/proto"

	khttp "github.com/go-kratos/kratos/v3/transport/http"

	"kratos_template/internal/conf"
	"kratos_template/internal/config"
)

// trustedProxyState 编译后的可信代理状态：原始配置快照（proto.Equal 判变）
// + 编译结果，经 atomic.Pointer 原子替换实现热更新，请求路径无锁读取。
type trustedProxyState struct {
	conf     *conf.Server // 当前配置快照，用于热更新判变
	nets     []*net.IPNet // CIDR 条目（如 10.0.0.0/8）
	ips      []net.IP     // 单 IP 条目（如 127.0.0.1）
	trustAll bool         // 列表为空 = 全信任（默认行为，恒采信转发头）
}

// newTrustedProxyState 编译可信代理配置：含 / 的条目按 CIDR 解析，其余按单 IP
// 解析；解析失败的条目丢弃（不视为全量失配，避免单条配置错误放大影响面）。
func newTrustedProxyState(c *conf.Server) *trustedProxyState {
	s := &trustedProxyState{
		conf:     c,
		trustAll: len(c.GetTrustedProxies()) == 0,
	}
	for _, p := range c.GetTrustedProxies() {
		if p == "" {
			continue
		}
		if strings.Contains(p, "/") {
			if _, ipnet, err := net.ParseCIDR(p); err == nil {
				s.nets = append(s.nets, ipnet)
			}
			continue
		}
		if ip := net.ParseIP(p); ip != nil {
			s.ips = append(s.ips, ip)
		}
	}
	return s
}

// trusted 判断直连对端地址是否为可信代理：列表为空（全信任）恒返回 true；
// 非空时提取对端 IP 逐条匹配 CIDR / 单 IP；对端地址解析失败视为不可信。
func (s *trustedProxyState) trusted(remoteAddr string) bool {
	if s.trustAll {
		return true
	}
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	for _, n := range s.nets {
		if n.Contains(ip) {
			return true
		}
	}
	for _, pip := range s.ips {
		if pip.Equal(ip) {
			return true
		}
	}
	return false
}

// TrustedProxy 可信代理组件：持有编译后的可信代理列表，HTTP 与 gRPC 服务器
// 共用同一实例，供 ClientIp（X-Real-Ip 采信）与 TraceId（traceparent /
// X-Request-ID 采信）判定转发头是否可信。
type TrustedProxy struct {
	state atomic.Pointer[trustedProxyState]
}

// NewTrustedProxy 创建可信代理组件（wire provider）：先以当前配置初始生效，
// 再按消费者标准模式订阅 server 配置节热更新（回调内配置快照未变化时跳过，
// 变化时编译新列表原子替换）。
func NewTrustedProxy(m *config.Manager) *TrustedProxy {
	t := &TrustedProxy{}
	t.apply(m.Get().GetServer())
	m.Subscribe("server", func(bc *conf.Bootstrap) {
		t.apply(bc.GetServer())
	})
	return t
}

// apply 应用可信代理配置：配置快照未变化时跳过，避免无谓的列表重建。
func (t *TrustedProxy) apply(c *conf.Server) {
	if cur := t.state.Load(); cur != nil && proto.Equal(cur.conf, c) {
		return
	}
	t.state.Store(newTrustedProxyState(c))
}

// Trusted 判断当前请求的直连对端是否可信代理：HTTP 取请求 RemoteAddr，
// gRPC 取 peer 地址；无法确定对端时视为不可信。
func (t *TrustedProxy) Trusted(ctx context.Context) bool {
	return t.state.Load().trusted(peerAddr(ctx))
}

// peerAddr 从 ctx 提取直连对端地址：HTTP 取 RemoteAddr，gRPC 取 grpc peer。
func peerAddr(ctx context.Context) string {
	if r, ok := khttp.RequestFromServerContext(ctx); ok {
		return r.RemoteAddr
	}
	if p, ok := grpcpeer.FromContext(ctx); ok {
		return p.Addr.String()
	}
	return ""
}
