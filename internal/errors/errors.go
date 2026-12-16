// Package errors 统一错误封装：错误 reason 一律取 api/error/v1 的
// ErrorReason 枚举字符串（如 "NOT_FOUND"），保证 API 错误码与 proto 定义一致。
// 业务层优先引用下方 sentinel 错误；需要携带动态消息时，
// 用 kratoserrors.NotFound(v1.ErrorReason_NOT_FOUND.String(), msg) 按需构造。
package errors

import (
	"fmt"

	v1 "kratos_template/api/error/v1"

	kratoserrors "github.com/go-kratos/kratos/v3/errors"
)

// 统一错误码（ErrorReason 枚举字符串），供日志、监控与错误判定使用。
var (
	ReasonInvalidArgument = v1.ErrorReason_INVALID_ARGUMENT.String()
	ReasonUnauthorized    = v1.ErrorReason_UNAUTHORIZED.String()
	ReasonForbidden       = v1.ErrorReason_FORBIDDEN.String()
	ReasonNotFound        = v1.ErrorReason_NOT_FOUND.String()
	ReasonConflict        = v1.ErrorReason_CONFLICT.String()
	ReasonInternal        = v1.ErrorReason_INTERNAL.String()
)

// sentinel 错误：固定消息的通用错误，可直接返回给调用方。
var (
	// ErrInvalidArgument 无效的请求参数。
	ErrInvalidArgument = kratoserrors.BadRequest(ReasonInvalidArgument, "无效的请求参数")
	// ErrUnauthorized 未认证或凭证失效。
	ErrUnauthorized = kratoserrors.Unauthorized(ReasonUnauthorized, "未认证")
	// ErrForbidden 已认证但无权限。
	ErrForbidden = kratoserrors.Forbidden(ReasonForbidden, "无权限")
	// ErrNotFound 资源不存在。
	ErrNotFound = kratoserrors.NotFound(ReasonNotFound, "资源不存在")
	// ErrConflict 资源冲突，如唯一键重复。
	ErrConflict = kratoserrors.Conflict(ReasonConflict, "资源冲突")
	// ErrInternal 服务端内部错误。
	ErrInternal = kratoserrors.InternalServer(ReasonInternal, "服务内部错误")
)

// NewInvalidArgument 构造携带动态消息的参数错误，reason 仍取统一枚举。
func NewInvalidArgument(format string, a ...any) error {
	return kratoserrors.BadRequest(ReasonInvalidArgument, fmt.Sprintf(format, a...))
}

// NewNotFound 构造携带动态消息的资源不存在错误。
func NewNotFound(format string, a ...any) error {
	return kratoserrors.NotFound(ReasonNotFound, fmt.Sprintf(format, a...))
}

// NewConflict 构造携带动态消息的资源冲突错误。
func NewConflict(format string, a ...any) error {
	return kratoserrors.Conflict(ReasonConflict, fmt.Sprintf(format, a...))
}

// NewInternal 构造携带动态消息的内部错误。
func NewInternal(format string, a ...any) error {
	return kratoserrors.InternalServer(ReasonInternal, fmt.Sprintf(format, a...))
}
