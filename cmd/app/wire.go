//go:build wireinject

// The build tag makes sure the stub is not built in the final build.

package main

import (
	"log/slog"

	"github.com/go-kratos/kratos/v3"
	"github.com/google/wire"

	"kratos_template/internal/app"
	"kratos_template/internal/conf"
	"kratos_template/internal/config"
	"kratos_template/internal/middleware"
	"kratos_template/internal/server"
	"kratos_template/internal/service"
)

// wireApp init kratos application.
func wireApp(*conf.Bootstrap, *slog.Logger, *config.Manager) (*kratos.App, func(), error) {
	panic(wire.Build(middleware.ProviderSet, newServerConf, server.ProviderSet, service.ProviderSet, app.NewApp))
}

// newServerConf 从 Bootstrap 提取服务器配置，供 server 构造函数注入。
func newServerConf(bc *conf.Bootstrap) *conf.Server {
	return bc.GetServer()
}
