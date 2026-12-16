// Package server 提供 kratos Server 实现，并声明 wire 依赖注入的 ProviderSet。
package server

import (
	"github.com/google/wire"

	"kratos_template/internal/config"
)

// ProviderSet is server providers.
var ProviderSet = wire.NewSet(NewHTTPServer, NewGRPCServer, NewBackgroundWithDefault)

// NewBackgroundWithDefault 创建后台定时任务 server（默认间隔），
// 经配置管理器订阅间隔热更新。
func NewBackgroundWithDefault(m *config.Manager) *Background {
	return NewBackground(0, m)
}
