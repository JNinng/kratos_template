package service

import (
	"context"

	v1 "kratos_template/api/crypto/v1"

	"kratos_template/internal/errors"
	"kratos_template/internal/middleware"
)

// CryptoService 公钥分发服务：加解密协商的第一步，客户端用返回的公钥
// （按 key_id）加密每次请求信封中的 key_cipher。接口明文访问，须保持在
// 认证白名单中。HTTP 与 gRPC 链路加解密完全独立（各自密钥环），
// 客户端按实际调用的协议取对应密钥集。
type CryptoService struct {
	v1.UnimplementedCryptoServiceServer
	crypto *middleware.Crypto
}

// NewCryptoService 创建公钥分发服务。
func NewCryptoService(c *middleware.Crypto) *CryptoService {
	return &CryptoService{crypto: c}
}

// GetPublicKey 返回 HTTP 与 gRPC 两条链路的密钥环公钥（各自独立，支持轮换 /
// 多密钥），主密钥以 primary 标记。
func (s *CryptoService) GetPublicKey(ctx context.Context, req *v1.GetPublicKeyRequest) (*v1.GetPublicKeyReply, error) {
	reply := &v1.GetPublicKeyReply{
		Http: buildKeySet(s.crypto.PublicKeys(middleware.ProtocolHTTP)),
		Grpc: buildKeySet(s.crypto.PublicKeys(middleware.ProtocolGRPC)),
	}
	if len(reply.GetHttp().GetKeys()) == 0 && len(reply.GetGrpc().GetKeys()) == 0 {
		return nil, errors.NewInternal("公钥不可用")
	}
	return reply, nil
}

// buildKeySet 将组件公钥信息转为 proto 密钥集。
func buildKeySet(keys []middleware.PublicKeyInfo) *v1.CryptoKeySet {
	set := &v1.CryptoKeySet{}
	for _, k := range keys {
		set.Keys = append(set.Keys, &v1.CryptoPublicKey{
			KeyId:     k.KeyID,
			PublicKey: k.PEM,
			Primary:   k.Primary,
			Algorithm: k.Algorithm,
		})
	}
	return set
}
