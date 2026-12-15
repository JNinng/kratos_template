// Package ip 提供本机服务器 IP 的探测能力，用于日志字段、上报等场景。
//
// 解析优先级（进程内缓存一次）：
//  1. INSTANCE_IP / POD_IP 环境变量（显式配置最优先）
//  2. 默认路由出口地址（UDP 探测，不实际发包）
//  3. 网卡上的首个非回环 IPv4
//
// 全部失败返回 unknown。
package ip

import (
	"net"
	"os"
	"sync"
	"sync/atomic"
)

var (
	mu     sync.Mutex // 串行化首次解析与重置，避免并发重复探测
	cached atomic.Pointer[string]
)

// Get 返回服务器 IP：优先 INSTANCE_IP/POD_IP 环境变量，其次默认路由出口地址
// （UDP 探测，不实际发包），最后兜底网卡上的首个非回环 IPv4。
// 全部失败返回 unknown；结果进程内缓存一次，命中缓存为无锁读，适合高频调用。
func Get() string {
	if s := cached.Load(); s != nil {
		return *s
	}
	mu.Lock()
	defer mu.Unlock()
	if s := cached.Load(); s != nil { // 双重检查：等锁期间可能已被其他 goroutine 解析
		return *s
	}
	s := resolve()
	cached.Store(&s)
	return s
}

// Reset 重新探测服务器 IP 并写入缓存，并发调用安全。
func Reset() {
	mu.Lock()
	defer mu.Unlock()
	s := resolve()
	cached.Store(&s)
}

// resolve 按 Get 的优先级探测一次服务器 IP。
func resolve() string {
	// 优先：环境变量显式配置
	for _, key := range []string{"INSTANCE_IP", "POD_IP"} {
		if ip := os.Getenv(key); ip != "" && isUsableIPv4(net.ParseIP(ip)) {
			return ip
		}
	}
	// 次选：默认路由出口地址（UDP 探测，不实际发包）
	if conn, err := net.Dial("udp", "114.114.114.114:53"); err == nil {
		defer conn.Close()
		if udpAddr, ok := conn.LocalAddr().(*net.UDPAddr); ok && isUsableIPv4(udpAddr.IP) {
			return udpAddr.IP.String()
		}
	}
	// 兜底：网卡上的首个非回环 IPv4
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, addr := range addrs {
			if ipNet, ok := addr.(*net.IPNet); ok && isUsableIPv4(ipNet.IP) {
				return ipNet.IP.String()
			}
		}
	}
	return "unknown"
}

// isUsableIPv4 报告是否为可用的非回环 IPv4 地址。
func isUsableIPv4(ip net.IP) bool {
	return ip != nil && ip.To4() != nil && !ip.IsLoopback() && !ip.IsUnspecified()
}
