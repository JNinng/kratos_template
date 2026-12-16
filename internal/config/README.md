# internal/config

配置加载与热更新的唯一入口（基于 kratos config），配置目标为 [internal/conf/conf.proto](../conf/conf.proto) 的 proto 定义（`conf.Bootstrap`）。

## 加载链

三个 source 按序合并，后者按 key 深覆盖前者：

1. 代码内默认值（[defaultConfig](config.go)：经 protojson `UseProtoNames` 序列化注入，键名为 proto 原始字段名 snake_case，与 yaml 键一致）
2. 配置文件 yaml（`--conf` 指定，结构与 conf.proto 一一对应）
3. 环境变量（`KRATOS_TEMPLATE_` 前缀）

显式写出的零值（含空值）即生效，不会被默认值覆盖。值支持 `${name:default}` 占位符，按「配置树内键 → 环境变量 → 默认值」展开，均缺失替换为空串。

## 热更新

- 文件变更 → 重合并：**快照立即更新**（`Get()` 不受延迟），回调经 **400ms 合并窗口**收敛为一次；相比经典防抖（每次变更重置计时），回调延迟有上界
- `OnChange(fn)`：全局回调，任意节变化且快照变更时通知一次
- `Subscribe(key, fn)`：按顶层配置节（`app` / `server` / `background` / `log` / `data_log`）订阅，仅该节真正变化时通知（变化定位经 `proto.Equal` 逐节比对）；回调 panic 被 recover，不影响通知链与其他订阅者
- 快照为 proto 深拷贝（`Get` 返回 `proto.Clone`），判变用 `proto.Equal`，避免指针字段导致的浅比较 / 共享修改

## 消费者标准模式

需要热更新配置的组件（含 wire 注入的）不集中写在 main，按四步接入：

1. 构造函数注入 `*config.Manager`（wire 自动接线），先 `apply(m.Get())` 使初始配置生效
2. `m.Subscribe("<配置节>", apply)` 订阅本组件关心的节
3. apply 内：读新配置 → 构建新资源 → 校验成功后原子替换 → 旧资源延迟关闭；失败保留旧实例并记错误日志
4. 请求路径经 atomic 快照读取，无锁

模板示例：[internal/middleware](../middleware/README.md) 各组件（`server` 节）、[internal/server/background.go](../server/background.go)（`background` 节，最小参考实现）。

## 新增配置字段

conf.proto 的 `Bootstrap` 登记字段 → `make config` → 同步 [defaultConfig](config.go) 与 [configs/kratos_template_name.yaml](../../configs/kratos_template_name.yaml)（根 README 有同款步骤）。新增顶层配置节后，同步更新 [watchKeys](config.go)（监听键）与 [sectionOf](config.go)（变化定位）。
