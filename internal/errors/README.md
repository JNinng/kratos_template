# internal/errors

统一错误封装：错误 reason 一律取 [api/error/v1](../../api/error/v1/error_reason.proto) 的 `ErrorReason` 枚举字符串（如 `NOT_FOUND`），保证 API 错误码与 proto 定义一致。

## 用法

- 固定消息：直接返回 sentinel（`errors.ErrNotFound` 等）
- 动态消息：`errors.NewNotFound("用户 %s 不存在", id)` 系构造函数
- 判定 / 日志 / 监控：`ReasonNotFound` 等 reason 常量

新增业务错误码：error_reason.proto 登记枚举 → `make api` → 本包补 reason 常量、sentinel 与构造函数。
