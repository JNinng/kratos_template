// Package app 命令行入口：根命令（默认直接启动服务）、keygen 密钥生成子命令
// 与 kratos 应用组装（供 wire 引用）。
package app

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/go-kratos/kratos/v3"
	kratoslog "github.com/go-kratos/kratos/v3/log"
	"github.com/go-kratos/kratos/v3/transport/grpc"
	"github.com/go-kratos/kratos/v3/transport/http"
	"github.com/spf13/cobra"
	"go.uber.org/zap"

	"kratos_template/internal/conf"
	"kratos_template/internal/config"
	"kratos_template/internal/datalog"
	"kratos_template/internal/logger"
	"kratos_template/internal/server"
	"kratos_template/pkg/id"
	"kratos_template/pkg/version"
)

// flagconf 配置文件路径。
var flagconf string

// rootCmd 根命令：不带子命令时直接启动服务，与原 flag 启动方式行为一致。
var rootCmd = &cobra.Command{
	Use:          "kratos_template_name",
	Short:        "kratos_template_name 服务",
	SilenceUsage: true, // 运行期错误（如配置加载失败）不需要打印用法
}

func init() {
	rootCmd.Flags().StringVar(&flagconf, "conf", "configs/kratos_template_name.yaml", "配置路径")
	rootCmd.AddCommand(versionCmd, keygenCmd)
}

// AppInjector 应用装配函数类型：由 cmd 层提供（wire 注入器），命令层与
// 依赖注入解耦——internal/app 不反向引用 cmd 包。
type AppInjector = func(*conf.Bootstrap, *slog.Logger, *config.Manager) (*kratos.App, func(), error)

// Execute 运行根命令；runApp 为 cmd 层提供的 wire 注入器。
func Execute(runApp AppInjector) error {
	rootCmd.RunE = func(cmd *cobra.Command, args []string) error {
		return run(runApp)
	}
	return rootCmd.Execute()
}

// run 原启动流程：加载配置、初始化日志、注册热更新订阅、wire 组装后运行。
func run(runApp AppInjector) error {
	configMgr, err := config.New(flagconf)
	if err != nil {
		return fmt.Errorf("load config failed: %w", err)
	}

	bc := configMgr.Get()
	if err := logger.Update(bc.GetLog()); err != nil {
		return fmt.Errorf("init logger failed: %w", err)
	}
	if err := datalog.Update(bc.GetDataLog()); err != nil {
		return fmt.Errorf("init data_log failed: %w", err)
	}

	// 配置节消费者各自订阅热更新（合并窗口收敛，回调带 recover 防护）
	configMgr.Subscribe("log", func(bc *conf.Bootstrap) {
		if err := logger.Update(bc.GetLog()); err != nil {
			fmt.Fprintln(os.Stderr, "update logger failed:", err)
		}
		setupDefaultLog(bc)
	})
	configMgr.Subscribe("data_log", func(bc *conf.Bootstrap) {
		if err := datalog.Update(bc.GetDataLog()); err != nil {
			fmt.Fprintln(os.Stderr, "update data_log failed:", err)
		}
	})
	// 全局订阅：记录配置变更日志
	configMgr.OnChange(func(bc *conf.Bootstrap) {
		logger.Info("config_changed",
			zap.String("http_addr", bc.GetServer().GetHttp().GetAddr()),
			zap.String("grpc_addr", bc.GetServer().GetGrpc().GetAddr()),
		)
	})

	var svcLogger *slog.Logger
	if bc.GetLog() != nil {
		svcLogger = serviceLogger(bc)
	}
	// wire 组装 servers + service + kratos.App；配置加载、日志初始化与 OnChange 注册留在本函数
	app, cleanup, err := runApp(bc, svcLogger, configMgr)
	if err != nil {
		panic(err)
	}
	defer cleanup()

	// 阻塞运行，收到 SIGTERM/SIGQUIT/SIGINT 后执行 AfterStop 清理
	if err := app.Run(); err != nil {
		panic(err)
	}
	return nil
}

// serviceLogger 将 logger.Log 适配为 kratos 使用的 slog 日志，附带服务上下文字段；
// 经 kratoslog.NewLogger 组装，保留 kratos 的 context 属性提取能力。
func serviceLogger(bc *conf.Bootstrap) *slog.Logger {
	return kratoslog.NewLogger(logger.AsSlogHandler(logger.Log.Load())).With(
		"service.id", id.InstantiateId(),
		"service.name", bc.GetApp().GetName(),
	)
}

// setupDefaultLog 重设 slog/kratos 默认日志（热更新后实例被替换，需重新挂载）；
// 没有 log 节时保持 slog 默认日志。
func setupDefaultLog(bc *conf.Bootstrap) {
	if bc.GetLog() == nil {
		return
	}
	kratoslog.SetDefault(serviceLogger(bc))
}

// NewApp 构建 kratos 应用生命周期管理器（与 kratos-layout 一致）；
// servers 由 wire 注入，本函数仅做组装。
func NewApp(bc *conf.Bootstrap, svcLogger *slog.Logger, configMgr *config.Manager, hs *http.Server, gs *grpc.Server, bg *server.Background) *kratos.App {
	metadata := map[string]string{}
	opts := []kratos.Option{
		kratos.ID(id.InstantiateId()),
		kratos.Name(bc.GetApp().GetName()),
		kratos.Version(version.Version),
		kratos.Metadata(metadata),
		kratos.Server(
			hs,
			gs,
			bg,
		),
		// 优雅关停等待在途请求的超时时间
		kratos.StopTimeout(5 * time.Second),
		kratos.AfterStart(func(ctx context.Context) error {
			kratoslog.Info("kratos_started", "version", version.Version, "commit", version.Commit,
				"date", version.Date, "go_version", version.GoVersion, "metadata", metadata)
			return nil
		}),
		// 收到退出信号（SIGTERM/SIGQUIT/SIGINT）时记录日志；此时日志实例尚未关闭
		kratos.BeforeStop(func(context.Context) error {
			kratoslog.Info("received_exit_signal__stopping")
			return nil
		}),
		// 退出顺序：先停配置监听，再关数据日志，最后关主日志，保证退出过程的日志能落盘
		kratos.AfterStop(func(context.Context) error { return configMgr.Close() }),
		kratos.AfterStop(func(context.Context) error { return datalog.Close() }),
		kratos.AfterStop(func(context.Context) error { return logger.Close() }),
	}
	if svcLogger != nil {
		opts = append(opts, kratos.Logger(svcLogger))
	}
	return kratos.New(opts...)
}
