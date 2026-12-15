# go_template

Go 服务项目模板：kratos v3 生命周期管理 + kratos HTTP / gRPC 双 server（proto 驱动 API），内置配置热更新、多实例日志、认证 / 可信代理 / 信封加解密等中间件能力（含加解密在线体验页）与完整的发布部署脚本，可直接作为新项目的起点。

## 目录结构

```
go_template/
├── api/                # API proto（ping / crypto / error 三个域，含 google.api.http 注解）与生成的桩代码
├── cmd/app/            # 入口 main.go + wire 依赖注入（wire.go / wire_gen.go）
├── configs/            # 配置文件 go_template.yaml
├── internal/           # 关键目录含 README.md（机制能力与深入导航）
│   ├── app/            # cobra 命令入口：根命令（默认启动服务）、version / keygen 子命令、kratos.App 组装
│   ├── conf/           # 配置 proto（conf.proto）与生成的 conf.pb.go
│   ├── config/         # 配置加载与热更新（Manager / Subscribe，消费者标准模式）
│   ├── datalog/        # 第二日志实例（data_log）适配
│   ├── errors/         # 统一错误封装（reason 对齐 api/error/v1 枚举）
│   ├── logger/         # 主日志（zap）适配，支持热更新与 slog 桥接
│   ├── middleware/     # recovery / trace_id / client_ip / access_log / auth / crypto / trusted_proxy
│   ├── service/        # 传输层适配：实现 api proto 生成的服务接口（DTO）
│   └── server/         # http / grpc / background 三个 transport.Server + 加解密体验页（含 wire ProviderSet）
├── pkg/                # crypto（信封协议原语）/ id / ip / safe / version 可复用包
├── build/              # goreleaser 配置与发布产物（dist/）
├── buf.yaml            # buf 模块定义（api + internal，依赖 googleapis）
├── buf.gen.yaml        # api proto 生成配置（pb / grpc / http 桩 / openapi.yaml）
├── buf.gen.config.yaml # conf proto 生成配置（conf.pb.go）
├── Makefile            # 代码生成与构建入口（make api / config / all）
├── openapi.yaml        # 由 buf 生成的 API 契约文档（勿手改）
├── server.sh           # Linux systemd 服务部署脚本
├── dockerfile          # 容器镜像构建
├── docker-compose.yml  # 容器编排
├── go_run.cmd / go_run.sh        # 本地启动（cmd+PowerShell / Linux）
└── project_new.cmd / project_new.sh  # 脚手架：复制模板生成新项目
```

## 快速开始

本地启动（自动切换到项目根目录，等价于 `go run ./cmd/app --conf configs/go_template.yaml`）：

```bash
# Windows（cmd / PowerShell）
go_run.cmd

# Linux
chmod +x go_run.sh
./go_run.sh
```

验证：

- HTTP：`curl http://localhost:8080/v1/ping` 返回 `{"message":"pong"}`，响应头含 `Traceparent` / `X-Trace-Id` / `X-Request-Id`
- gRPC：监听 `:9000`，服务名 `ping.v1.PingService`

## proto 与代码生成（kratos 命令）

API 与配置结构均以 proto 为唯一事实来源，通过 buf + Makefile 生成，禁止手改生成文件（`*.pb.go`、`openapi.yaml`）：

```bash
make init     # 安装代码生成工具（buf CLI / wire CLI）
make api      # 生成 api proto：ping.pb.go / ping_grpc.pb.go / ping_http.pb.go / openapi.yaml
make config   # 生成配置 proto：internal/conf/conf.pb.go
make wire     # 生成依赖注入代码：cmd/app/wire_gen.go（go run wire，无需本机安装）
make all      # 依次执行 api、config、wire、go mod tidy
make build    # 编译到 bin/（注入版本信息）
```

插件全部经 `go run` 拉起（protoc-gen-go / protoc-gen-go-grpc / protoc-gen-go-http / protoc-gen-openapi / wire），本机只需安装 buf CLI。

依赖注入采用 google/wire（与 kratos-layout 一致）：各层声明 ProviderSet（`internal/server` / `internal/service`），`cmd/app/wire.go` 声明注入器（仅构建时参与编译），`wire_gen.go` 为生成产物随源码提交。配置加载、日志初始化与 OnChange 回调注册留在 main，wire 负责组装 servers + service + kratos.App。

**新增 API**：

1. 在 `api/<domain>/<version>/` 定义 proto，RPC 挂 `google.api.http` 注解生成路由
2. `make api` 生成桩代码
3. 在 `internal/service/` 实现 `v1.Unimplemented<Xxx>ServiceServer`，并登记到该包的 `ProviderSet`
4. 在 `internal/server/http.go` 与 `grpc.go` 注册服务（`Register<Xxx>HTTPServer` / `Register<Xxx>Server`）
5. `make wire` 重新生成注入代码

**新增配置字段**：

1. 在 [internal/conf/conf.proto](internal/conf/conf.proto) 的 `Bootstrap` 中登记字段
2. `make config` 重新生成
3. 同步更新 [internal/config/config.go](internal/config/config.go) 的 `defaultConfig` 代码默认值与 [configs/go_template.yaml](configs/go_template.yaml)

## 配置

配置文件 [configs/go_template.yaml](configs/go_template.yaml)，结构与 `conf.proto` 一一对应，支持占位符语法：

- `${app.name}`：引用配置文件内其他键（按 `.` 分层路径）
- `${LOG_LEVEL:info}`：引用环境变量 `GO_TEMPLATE_LOG_LEVEL`，未设置时使用默认值

加载链为 代码内默认值 → yaml → 环境变量（`GO_TEMPLATE_` 前缀），后者按 key 深合并覆盖前者；显式写出的零值（含空值）即生效，不会被默认值覆盖。

修改配置文件后热更新立即生效，无需重启；连续变更经 400ms 合并窗口收敛为一次回调。

**订阅式热更新（组件级）**：需要热更新配置的组件（含 wire 注入的）按消费者标准模式接入，不集中写在 main：

1. 构造函数注入 `*config.Manager`（wire 自动接线），先 `apply(m.Get())` 使初始配置生效
2. `m.Subscribe("<配置节>", apply)` 订阅本组件关心的配置节（回调带 recover 防护，仅在该节真正变化时通知）
3. apply 内：读取新配置 → 构建新资源 → 校验成功后原子替换 → 旧资源延迟关闭；失败保留旧实例并记错误日志
4. 请求路径经 atomic 快照读取，无锁

模板内示例：[internal/server/background.go](internal/server/background.go) 订阅 `background` 节实现输出间隔热更新。

注意：`server.addr` / `timeout` 等 server 级配置热更新不会改变 kratos 已绑定的监听，需重启生效；适合热更新的是资源/参数类配置（日志、后台任务间隔、连接池参数、功能开关）。

日志支持多实例：主日志 `log`（默认同时输出到控制台与 `logs/go_template.log`）与数据日志 `data_log`；新增实例需在 `conf.proto` 与代码中显式适配。

## 构建

发布构建在 `build/` 目录执行（goreleaser 自动先复制配置与部署脚本、再编译打压缩包，产物输出到 `build/dist/`）：

```bash
cd build
goreleaser release --snapshot --skip=publish --clean
```

- 产物：Windows/Linux × amd64/arm64 压缩包，内含二进制 `go_template`、配置 `go_template.yaml`、部署三件套（`server.sh` / `docker-compose.yml` / `dockerfile`），解压即部署
- 版本信息通过 ldflags 注入 `pkg/version`（Version/Commit/Date）

## 部署

解压发布包后，二进制、配置与部署脚本同目录：

```bash
# systemd 方式（幂等，详见 server.sh 文件头说明）
./server.sh install    # 注册并启动服务（自动创建运行用户 go_template）
./server.sh status | logs | restart | stop | uninstall

# Docker 方式
docker compose up -d
```

## 脚手架：生成新项目

把当前模板复制为同级目录的新项目，并替换所有 `go_template` 引用（模块名、import、proto 的 go_package、配置文件名、部署脚本等）：

```bash
# Windows（cmd / PowerShell）
project_new.cmd my_project

# Linux
./project_new.sh my_project
```

项目名仅允许字母、数字、`.`、`_`、`-`（模块路径各段以 `/` 分隔，目录名取最后一段）；目标目录若已存在则必须为空。生成后无需手改任何文件即可编译运行。

## 行尾约定

`.gitattributes` 统一管理：`*.cmd`/`*.bat`/`*.ps1` 强制 CRLF，`*.sh`、Go 源码与配置文件强制 LF（Windows 检出亦保持 LF，保证脚本可直接上传服务器执行）。

## 许可证

[MIT](LICENSE)
