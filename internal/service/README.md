# internal/service

传输层适配：实现 api proto 生成的服务接口，入参 / 出参均为 proto DTO，负责请求解析与响应组装。不访问存储、不引入 PO；业务逻辑由后续引入的 biz 层承接（kratos-layout 分层约定）。

新增 API 时在此实现 `v1.Unimplemented<Xxx>ServiceServer` 并登记 [ProviderSet](service.go)（完整步骤见根 README「新增 API」）。
