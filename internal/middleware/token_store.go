package middleware

import (
	"sync"
	"time"
)

// TokenStore 简易内存 token 容器：token -> 过期时间（零值表示永不过期），
// 过期判定惰性执行（Valid 时顺手清理过期条目），并发安全。
// 适合模板演示与本地调试；生产场景应替换为 Redis 等共享存储或接入 OAuth/JWT。
type TokenStore struct {
	mu     sync.RWMutex
	tokens map[string]time.Time
}

// NewTokenStore 创建 token 容器，预置硬编码的演示 token "test"（永不过期）。
func NewTokenStore() *TokenStore {
	s := &TokenStore{tokens: make(map[string]time.Time)}
	s.tokens["test"] = time.Time{}
	return s
}

// Add 写入 token；ttl 为 0 时永不过期，否则到期后自动失效。
func (s *TokenStore) Add(token string, ttl time.Duration) {
	var exp time.Time
	if ttl > 0 {
		exp = time.Now().Add(ttl)
	}
	s.mu.Lock()
	s.tokens[token] = exp
	s.mu.Unlock()
}

// Remove 删除 token。
func (s *TokenStore) Remove(token string) {
	s.mu.Lock()
	delete(s.tokens, token)
	s.mu.Unlock()
}

// Valid 判断 token 是否存在且未过期，token 为空直接返回 false。
func (s *TokenStore) Valid(token string) bool {
	if token == "" {
		return false
	}
	s.mu.RLock()
	exp, ok := s.tokens[token]
	s.mu.RUnlock()
	if !ok || (!exp.IsZero() && time.Now().After(exp)) {
		// 未命中或已过期：加写锁重读，仍过期则顺手清理（可能已被并发 Add 续期）
		s.mu.Lock()
		exp, ok = s.tokens[token]
		if ok && !exp.IsZero() && time.Now().After(exp) {
			delete(s.tokens, token)
			ok = false
		}
		s.mu.Unlock()
	}
	return ok && (exp.IsZero() || !time.Now().After(exp))
}
