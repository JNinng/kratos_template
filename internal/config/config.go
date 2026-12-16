// Package config 提供配置加载、代码内默认值、${} 占位符展开与文件热更新。
//
// 基于 kratos config 实现，配置目标为 internal/conf 的 proto 定义（conf.Bootstrap）：
//   - 代码内默认值（defaultConfig）、配置文件（yaml）与 KRATOS_TEMPLATE_ 前缀
//     环境变量按声明顺序合并为配置树，后者按 key 覆盖前者：yaml 未写的键
//     使用代码内默认值，显式写出的值（含零值）覆盖默认值
//   - 值中的 ${name:default} 占位符按「配置树内 -> 环境变量 -> 默认值」展开，
//     三者均缺失时替换为空串（kratos 默认行为）
//   - 文件变更后自动重新合并与展开，全局回调经 OnChange 注册；
//     组件级热更新经 Subscribe 按配置节订阅（回调带 recover 防护）
//
// 默认值经 protojson（UseProtoNames）序列化后注入，键名为 proto 原始字段名
// （snake_case），与 yaml 键保持一致；整棵树经 kratos 合并后 Scan 到 proto 结构时
// 由 protojson 解析（Duration 等类型使用 proto3 JSON 语法）。
package config

import (
	"context"
	"sync"
	"time"

	kratosconfig "github.com/go-kratos/kratos/v3/config"
	"github.com/go-kratos/kratos/v3/config/env"
	"github.com/go-kratos/kratos/v3/config/file"
	"go.uber.org/zap"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"

	"kratos_template/internal/conf"
	"kratos_template/internal/logger"
)

// EnvPrefix 环境变量统一前缀：KRATOS_TEMPLATE_LOG_LEVEL 会被映射为配置树顶层键
// LOG_LEVEL，供占位符 ${LOG_LEVEL:info} 引用。
const EnvPrefix = "KRATOS_TEMPLATE"

// protojsonNames 默认值序列化选项：UseProtoNames 输出 proto 原始字段名
// （snake_case，如 data_log / max_size），与 yaml 配置键一致，
// 保证深合并按相同 key 覆盖（protojson 默认输出 lowerCamelCase，会导致键名不一致）。
var protojsonNames = protojson.MarshalOptions{UseProtoNames: true}

// defaultConfig 代码内默认配置，作为配置树的最底层；
// yaml 与环境变量按 key 覆盖，显式写出的零值即生效，无需区分"未设置"。
var defaultConfig = &conf.Bootstrap{
	App: &conf.App{
		Name: "kratos_template_name",
	},
	Server: &conf.Server{
		Http: &conf.Server_HTTP{
			Addr:    ":8080",
			Timeout: durationpb.New(time.Second),
		},
		Grpc: &conf.Server_GRPC{
			Addr:    ":9000",
			Timeout: durationpb.New(time.Second),
		},
		// 认证中间件默认关闭，白名单仅含公钥分发接口（加解密协商依赖该接口，须始终可访问）
		Auth: &conf.Server_Auth{
			Whitelist: []string{
				"/v1/crypto/key",
				"/crypto.v1.CryptoService/GetPublicKey",
			},
		},
		// 可信代理列表默认为空 = 全信任（采信 X-Real-Ip / traceparent 等转发头）
		// 加解密中间件默认关闭（http/grpc 子节完全独立，各自密钥环与算法白名单）；
		// keys 为空时使用启动随机生成的临时密钥，算法白名单为空时使用内置默认；
		// 明文白名单默认放行体验页（HTTP）与公钥分发（gRPC，gRPC 请求恒有消息体，
		// 禁 none 后空请求也须白名单放行，否则协商死锁）
		Crypto: &conf.Server_Crypto{
			Http: &conf.Server_Crypto_Protocol{
				PlaintextWhitelist: []string{"/playground/**"},
			},
			Grpc: &conf.Server_Crypto_Protocol{
				PlaintextWhitelist: []string{"/crypto.v1.CryptoService/GetPublicKey"},
			},
		},
	},
	Log: &conf.Log{
		Level:         "${LOG_LEVEL:info}",
		Format:        "json",
		Path:          "logs/kratos_template_name.log",
		MaxSize:       200,
		MaxAge:        60,
		MaxBackups:    60,
		Compress:      true,
		ToConsole:     true,
		ConsoleFormat: "text",
	},
	DataLog: &conf.Log{
		Level:         "info",
		Format:        "json",
		Path:          "logs/data_log.log",
		MaxSize:       200,
		MaxAge:        60,
		MaxBackups:    60,
		Compress:      true,
		ToConsole:     false,
		ConsoleFormat: "text",
	},
	// 与 server.BackgroundInterval 保持一致
	Background: &conf.Background{
		Interval: durationpb.New(5 * time.Second),
	},
}

// defaultsSource 提供代码内默认值，须置于 source 链首位；
// 整棵默认树以单个 json KeyValue 注入，由 kratos 解码并参与合并。
type defaultsSource struct{}

func (defaultsSource) Load() ([]*kratosconfig.KeyValue, error) {
	data, err := protojsonNames.Marshal(defaultConfig)
	if err != nil {
		return nil, err
	}
	return []*kratosconfig.KeyValue{{Key: "defaults", Value: data, Format: "json"}}, nil
}

func (defaultsSource) Watch() (kratosconfig.Watcher, error) {
	return &noopWatcher{done: make(chan struct{})}, nil
}

// noopWatcher 静态源的空观察者：Next 永久阻塞，Stop 后退出。
type noopWatcher struct {
	once sync.Once
	done chan struct{}
}

func (w *noopWatcher) Next() ([]*kratosconfig.KeyValue, error) {
	<-w.done
	return nil, context.Canceled
}

func (w *noopWatcher) Stop() error {
	w.once.Do(func() { close(w.done) })
	return nil
}

// watchKeys 需要监听热更新的顶层配置键；配置节缺失时跳过监听。
var watchKeys = []string{"app", "server", "background", "log", "data_log"}

// notifyWindow 变更通知的合并窗口：首次变更启动窗口，窗口内的后续变更仅
// 刷新快照，窗口结束时以最新快照通知一次；相比经典防抖（每次变更重置计时）
// 回调延迟有上界，不会因持续写盘被无限推迟。
const notifyWindow = 400 * time.Millisecond

// Manager 负责配置的加载、占位符展开、热更新与快照读取。
// 快照类型为 proto 结构：比较用 proto.Equal，读取返回 proto.Clone，
// 避免内部字段为指针导致的浅比较 / 共享修改问题。
type Manager struct {
	mu       sync.RWMutex
	current  *conf.Bootstrap
	conf     kratosconfig.Config
	onChange []func(*conf.Bootstrap)
	subs     map[string][]func(*conf.Bootstrap) // 按配置节订阅的热更新回调
	changed  map[string]struct{}                // 当前合并窗口内发生变化的配置节
	timer    *time.Timer                        // notifyWindow 合并窗口计时器，非 nil 表示窗口内已有变更
}

// New 加载 path 指向的配置文件并启动文件监听。
func New(path string) (*Manager, error) {
	c := kratosconfig.New(
		kratosconfig.WithSource(
			defaultsSource{},         // 默认值
			file.NewSource(path),     // yaml 覆盖默认值
			env.NewSource(EnvPrefix), // 环境变量覆盖 yaml
		),
	)
	if err := c.Load(); err != nil {
		return nil, err
	}
	m := &Manager{
		conf:    c,
		subs:    make(map[string][]func(*conf.Bootstrap)),
		changed: make(map[string]struct{}),
	}
	if err := m.reload(); err != nil {
		return nil, err
	}
	// kratos 的 Watch 依赖已缓存的键值，先读取以建立缓存，再注册观察者；
	// yaml 中未定义的配置节跳过监听
	for _, key := range watchKeys {
		if v := c.Value(key); v.Load() == nil {
			continue
		}
		if err := c.Watch(key, func(string, kratosconfig.Value) { m.notify(key) }); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// Get 返回当前配置快照（深拷贝，调用方可安全持有与读取）。
func (m *Manager) Get() *conf.Bootstrap {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return proto.Clone(m.current).(*conf.Bootstrap)
}

// OnChange 注册全局配置变更回调（任何配置节变化且快照变更时通知一次），
// 回调参数为变更后的配置快照。
// 回调经合并窗口收敛：单次文件变更（多个观察者各触发一次）与窗口内的连续
// 变更均只通知一次，回调收到窗口结束时的最新快照。
// 按配置节订阅请使用 Subscribe。
func (m *Manager) OnChange(fn func(*conf.Bootstrap)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onChange = append(m.onChange, fn)
}

// Subscribe 按顶层配置节（如 "log"、"data_log"、"background"）订阅热更新：
// 仅该配置节真正变化时在合并窗口结束后通知一次，fn 收到最新完整快照（自行取所需节）。
// 订阅者在回调 panic 时被 recover 并记录错误日志，不会影响通知链与其他订阅者。
// 消费者标准模式：构造函数内先 apply(m.Get()) 使初始配置生效，再 Subscribe 注册回调；
// 回调内构建新资源、校验成功后原子替换，失败保留旧实例并记错误日志。
func (m *Manager) Subscribe(key string, fn func(*conf.Bootstrap)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.subs[key] = append(m.subs[key], fn)
}

// Close 停止文件监听并取消未触发的合并通知。
func (m *Manager) Close() error {
	m.mu.Lock()
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
	m.mu.Unlock()
	return m.conf.Close()
}

// notify 在文件变更后重新加载配置；快照无变化时不触发任何回调。
// 快照在每次变更后立即更新（Get 不受窗口延迟影响），回调则经合并窗口收敛：
// 首次变更启动 notifyWindow 窗口，窗口内的后续变更仅刷新快照并累计变化节，
// 窗口结束时全局回调通知一次、变化节订阅者按节通知。
func (m *Manager) notify(key string) {
	var next conf.Bootstrap
	if err := m.conf.Scan(&next); err != nil {
		return // 保留旧快照，等待下一次变更重试
	}
	m.mu.Lock()
	if proto.Equal(&next, m.current) {
		m.mu.Unlock()
		return
	}
	// 定位真正变化的配置节，供窗口结束后按节路由订阅者
	if sectionChanged(&next, m.current, key) {
		m.changed[key] = struct{}{}
	}
	m.current = proto.Clone(&next).(*conf.Bootstrap)
	if m.timer == nil {
		m.timer = time.AfterFunc(notifyWindow, m.fire)
	}
	m.mu.Unlock()
}

// fire 合并窗口结束后触发回调：全局回调一次，各变化节的订阅者按节通知；
// 回调带 recover 防护，单个订阅者异常不影响通知链。
func (m *Manager) fire() {
	m.mu.Lock()
	m.timer = nil
	cur := proto.Clone(m.current).(*conf.Bootstrap)
	cbs := m.onChange
	changed := m.changed
	m.changed = make(map[string]struct{})
	m.mu.Unlock()
	for _, cb := range cbs {
		safeCall("", cur, cb)
	}
	for key := range changed {
		for _, fn := range m.subsFor(key) {
			safeCall(key, cur, fn)
		}
	}
}

// subsFor 读取指定配置节的订阅者列表。
func (m *Manager) subsFor(key string) []func(*conf.Bootstrap) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.subs[key]
}

// safeCall 带 recover 防护地调用配置回调，panic 值与所在配置节记入错误日志。
func safeCall(key string, bc *conf.Bootstrap, fn func(*conf.Bootstrap)) {
	defer func() {
		if r := recover(); r != nil {
			logger.Error("config_callback_panic",
				zap.String("key", key),
				zap.Any("panic_value", r),
				zap.Stack("stack"),
			)
		}
	}()
	fn(bc)
}

// sectionOf 取配置快照中指定顶层配置节的 proto 消息。
func sectionOf(bc *conf.Bootstrap, key string) proto.Message {
	switch key {
	case "app":
		return bc.GetApp()
	case "server":
		return bc.GetServer()
	case "background":
		return bc.GetBackground()
	case "log":
		return bc.GetLog()
	case "data_log":
		return bc.GetDataLog()
	}
	return nil
}

// sectionChanged 判断指定配置节在两次快照间是否发生变化。
func sectionChanged(next, cur *conf.Bootstrap, key string) bool {
	return !proto.Equal(sectionOf(next, key), sectionOf(cur, key))
}

// reload 加载配置到当前快照。
func (m *Manager) reload() error {
	var c conf.Bootstrap
	if err := m.conf.Scan(&c); err != nil {
		return err
	}
	m.mu.Lock()
	m.current = proto.Clone(&c).(*conf.Bootstrap)
	m.mu.Unlock()
	return nil
}
