package server

import (
	_ "embed"
	"encoding/base64"
	"fmt"
	"slices"

	kerrors "github.com/go-kratos/kratos/v3/errors"
	http "github.com/go-kratos/kratos/v3/transport/http"

	"kratos_template/internal/middleware"
	"kratos_template/pkg/crypto"
)

// playgroundHTML 加解密体验页（go:embed 内嵌，单文件无外部依赖）。
//
//go:embed web/playground.html
var playgroundHTML string

// registerPlayground 注册加解密体验页与配套 API（明文调试工具）：
//   - 手写 handler 不调用 ctx.Middleware，因此不经过认证等 transport 中间件；
//   - crypto 编码钩子按 server.crypto.http 的 plaintext_whitelist 判定豁免，
//     默认配置含 /playground/**（禁用 none 后体验页 API 仍可明文调用）。
//
// 页面按算法组合（非对称 + 对称）选择体验项，算法能力来自
// crypto.SupportedAsymmetricAlgorithms / SupportedSymmetricAlgorithms（代码
// 硬编码，不受配置启停影响）。生产部署如需关闭体验页，移除本注册调用并
// 删除默认白名单中的 /playground/** 条目即可。
func registerPlayground(srv *http.Server, c *middleware.Crypto) {
	r := srv.Route("/")
	r.Handle("GET", middleware.PlaygroundPathPrefix, func(ctx http.Context) error {
		w := ctx.Response()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(200)
		_, err := w.Write([]byte(playgroundHTML))
		return err
	})
	r.Handle("GET", middleware.PlaygroundPathPrefix+"/api/algorithms", func(ctx http.Context) error {
		return ctx.Result(200, map[string]any{
			"asymmetric": crypto.SupportedAsymmetricAlgorithms,
			"symmetric":  crypto.SupportedSymmetricAlgorithms,
		})
	})
	r.Handle("GET", middleware.PlaygroundPathPrefix+"/api/keys", func(ctx http.Context) error {
		protocol := ctx.Query().Get("protocol")
		if protocol != middleware.ProtocolHTTP && protocol != middleware.ProtocolGRPC {
			return kerrors.BadRequest("PLAYGROUND", fmt.Sprintf("protocol 仅支持 %s / %s", middleware.ProtocolHTTP, middleware.ProtocolGRPC))
		}
		keys := c.PublicKeys(protocol)
		items := make([]map[string]any, 0, len(keys))
		for _, k := range keys {
			items = append(items, map[string]any{
				"key_id":     k.KeyID,
				"algorithm":  k.Algorithm,
				"primary":    k.Primary,
				"public_key": k.PEM,
			})
		}
		return ctx.Result(200, map[string]any{"protocol": protocol, "keys": items})
	})
	r.Handle("POST", middleware.PlaygroundPathPrefix+"/api/asymmetric/encrypt", func(ctx http.Context) error {
		var req struct {
			Protocol  string `json:"protocol"`
			KeyID     string `json:"key_id"`
			Algorithm string `json:"algorithm"`
			Plaintext string `json:"plaintext"`
		}
		if err := ctx.Bind(&req); err != nil {
			return err
		}
		cipherText, err := c.EncryptAsymmetric(req.Protocol, req.KeyID, req.Algorithm, []byte(req.Plaintext))
		if err != nil {
			return kerrors.BadRequest("PLAYGROUND", err.Error())
		}
		return ctx.Result(200, map[string]any{"ciphertext": cipherText})
	})
	r.Handle("POST", middleware.PlaygroundPathPrefix+"/api/asymmetric/decrypt", func(ctx http.Context) error {
		var req struct {
			Protocol   string `json:"protocol"`
			KeyID      string `json:"key_id"`
			Algorithm  string `json:"algorithm"`
			CipherText string `json:"ciphertext"`
		}
		if err := ctx.Bind(&req); err != nil {
			return err
		}
		plain, err := c.DecryptAsymmetric(req.Protocol, req.KeyID, req.Algorithm, req.CipherText)
		if err != nil {
			return kerrors.BadRequest("PLAYGROUND", err.Error())
		}
		return ctx.Result(200, map[string]any{"plaintext": string(plain)})
	})
	r.Handle("POST", middleware.PlaygroundPathPrefix+"/api/symmetric/encrypt", func(ctx http.Context) error {
		var req struct {
			Algorithm string `json:"algorithm"`
			Key       string `json:"key"`
			IV        string `json:"iv"`
			Plaintext string `json:"plaintext"`
		}
		if err := ctx.Bind(&req); err != nil {
			return err
		}
		if err := checkSymmetricAlgorithm(req.Algorithm); err != nil {
			return err
		}
		key, err := decodeB64("key", req.Key, crypto.KeySize)
		if err != nil {
			return err
		}
		iv := []byte(req.IV)
		if req.IV == "" {
			if iv, err = crypto.NewIV(); err != nil {
				return err
			}
		} else if iv, err = decodeB64("iv", req.IV, crypto.IVSize); err != nil {
			return err
		}
		cipherText, err := crypto.Encrypt([]byte(req.Plaintext), key, iv)
		if err != nil {
			return kerrors.BadRequest("PLAYGROUND", err.Error())
		}
		return ctx.Result(200, map[string]any{"iv": b64Encode(iv), "ciphertext": b64Encode(cipherText)})
	})
	r.Handle("POST", middleware.PlaygroundPathPrefix+"/api/symmetric/decrypt", func(ctx http.Context) error {
		var req struct {
			Algorithm  string `json:"algorithm"`
			Key        string `json:"key"`
			IV         string `json:"iv"`
			CipherText string `json:"ciphertext"`
		}
		if err := ctx.Bind(&req); err != nil {
			return err
		}
		if err := checkSymmetricAlgorithm(req.Algorithm); err != nil {
			return err
		}
		key, err := decodeB64("key", req.Key, crypto.KeySize)
		if err != nil {
			return err
		}
		iv, err := decodeB64("iv", req.IV, crypto.IVSize)
		if err != nil {
			return err
		}
		cipherText, err := decodeB64("ciphertext", req.CipherText, 0)
		if err != nil {
			return err
		}
		plain, err := crypto.Decrypt(cipherText, key, iv)
		if err != nil {
			return kerrors.BadRequest("PLAYGROUND", err.Error())
		}
		return ctx.Result(200, map[string]any{"plaintext": string(plain)})
	})
	r.Handle("POST", middleware.PlaygroundPathPrefix+"/api/envelope/simulate", func(ctx http.Context) error {
		var req struct {
			Protocol   string `json:"protocol"`
			KeyID      string `json:"key_id"`
			Asymmetric string `json:"asymmetric"`
			Symmetric  string `json:"symmetric"`
			Plaintext  string `json:"plaintext"`
		}
		if err := ctx.Bind(&req); err != nil {
			return err
		}
		sim, err := c.SimulateEnvelope(req.Protocol, req.KeyID, req.Asymmetric, req.Symmetric, []byte(req.Plaintext))
		if err != nil {
			return kerrors.BadRequest("PLAYGROUND", err.Error())
		}
		return ctx.Result(200, sim)
	})
}

// checkSymmetricAlgorithm 校验体验页选择的对称算法为代码已实现算法。
func checkSymmetricAlgorithm(algorithm string) error {
	if algorithm == "" {
		return kerrors.BadRequest("PLAYGROUND", "对称算法未声明")
	}
	if slices.Contains(crypto.SupportedSymmetricAlgorithms, algorithm) {
		return nil
	}
	return kerrors.BadRequest("PLAYGROUND", fmt.Sprintf("对称算法 %q 尚未实现", algorithm))
}

// decodeB64 解析 base64 字段；want>0 时校验解码后长度。
func decodeB64(name, value string, want int) ([]byte, error) {
	data, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return nil, kerrors.BadRequest("PLAYGROUND", fmt.Sprintf("%s 非 base64 编码", name))
	}
	if want > 0 && len(data) != want {
		return nil, kerrors.BadRequest("PLAYGROUND", fmt.Sprintf("%s 解码后长度必须为 %d 字节（当前 %d）", name, want, len(data)))
	}
	return data, nil
}

// b64Encode base64(std) 编码快捷函数。
func b64Encode(data []byte) string {
	return base64.StdEncoding.EncodeToString(data)
}
