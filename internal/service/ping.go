// Package service 传输层适配：实现 api proto 生成的服务接口（DTO），
// 负责请求解析与响应组装；业务逻辑由后续引入的 biz 层承接，
// 本层不访问存储、不引入 PO（与 kratos-layout 分层约定一致）。
package service

import (
	"context"

	v1 "kratos_template/api/ping/v1"

	"kratos_template/internal/logger"
)

// PingService 健康检查服务。
type PingService struct {
	v1.UnimplementedPingServiceServer
}

// NewPingService 创建健康检查服务。
func NewPingService() *PingService {
	return &PingService{}
}

// Ping 健康检查：返回 pong。
func (s *PingService) Ping(ctx context.Context, req *v1.PingRequest) (*v1.PingReply, error) {
	logger.InfoCtx(ctx, "ping")
	return &v1.PingReply{Message: "pong"}, nil
}
