// Package server 提供 kratos Server 实现，并声明 wire 依赖注入的 ProviderSet。
package server

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"

	"go_template/internal/conf"
	"go_template/internal/config"
	"go_template/internal/logger"
)

// BackgroundInterval 后台任务输出日志的默认间隔（与 config 默认配置的
// background.interval 保持一致）。
const BackgroundInterval = 5 * time.Second

// Background 后台定时任务 server：周期性输出 debug/info 两级日志，
// 实现 kratos transport.Server 接口，随应用生命周期启动与停止；
// 订阅 background 配置节，输出间隔支持热更新（原子替换，下次 tick 生效）。
type Background struct {
	intervalNanos atomic.Int64
	stopCh        chan struct{}
	stopOnce      sync.Once
}

// NewBackground 创建后台定时任务 server，interval 为初始输出间隔（<=0 时取默认值）；
// m 非 nil 时按消费者标准模式接入热更新：先应用当前配置，再订阅 background 节。
func NewBackground(interval time.Duration, m *config.Manager) *Background {
	if interval <= 0 {
		interval = BackgroundInterval
	}
	s := &Background{stopCh: make(chan struct{})}
	s.intervalNanos.Store(int64(interval))
	if m != nil {
		s.applyConf(m.Get())
		m.Subscribe("background", s.applyConf)
	}
	return s
}

// applyConf 应用 background 配置节：间隔变化时原子替换，下次 tick 生效；
// 未设置或非法值（<=0）保持现状。由配置合并窗口触发，回调带 recover 防护。
func (s *Background) applyConf(bc *conf.Bootstrap) {
	iv := bc.GetBackground().GetInterval().AsDuration()
	if iv <= 0 || iv == s.interval() {
		return
	}
	s.intervalNanos.Store(int64(iv))
	logger.Info("background_interval_changed", zap.Duration("interval", iv))
}

// interval 返回当前输出间隔。
func (s *Background) interval() time.Duration {
	return time.Duration(s.intervalNanos.Load())
}

// Start 周期性输出日志，阻塞至应用上下文取消或 Stop 被调用。
//
// 注意：kratos 传入 Start 的 ctx 不可取消（源自 app 的父 ctx），
// 退出依赖 Stop() 关闭 stopCh 使本方法返回。
// 间隔读取走原子值：热更新改间隔后，下一次 tick 即按新间隔计时。
func (s *Background) Start(ctx context.Context) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-s.stopCh:
			return nil
		case <-time.After(s.interval()):
			s.tick(ctx)
		}
	}
}

// Stop 关闭停止通道使 Start 返回（transport.Server 契约），幂等。
func (s *Background) Stop(ctx context.Context) error {
	s.stopOnce.Do(func() { close(s.stopCh) })
	return nil
}

// tick 输出 debug 与 info 两级日志。
func (s *Background) tick(ctx context.Context) {
	logger.DebugCtx(ctx, "background_tick", zap.Duration("interval", s.interval()))
	logger.InfoCtx(ctx, "background_tick", zap.Duration("interval", s.interval()))
}
