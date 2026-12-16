// 加解密体验页（Playground）原语：模拟客户端动作并逐步输出信封中间产物，
// 供 internal/server 的体验页路由调用（页面与 API 见 server/playground.md）。
// 与线上加解密机制同源——复用 openHeaderEnvelope 验证管道与配置密钥环，
// 仅面向调试演示，不参与请求链路；生产关闭方式见 server/playground.md。
package middleware

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"kratos_template/pkg/crypto"
)

// EncryptAsymmetric 体验页：用配置密钥环中指定条目的公钥加密明文
// （模拟客户端加密 key_cipher 的动作），返回 base64 密文。algorithm 须与
// 密钥条目配对算法严格一致（防借壳），且为已实现算法。
func (c *Crypto) EncryptAsymmetric(protocol, keyID, algorithm string, plaintext []byte) (string, error) {
	item := c.protocolState(protocol).keys.Get(keyID)
	if item == nil {
		return "", fmt.Errorf("未知的密钥 ID %q", keyID)
	}
	if err := checkAsymmetricPairing(keyID, item, algorithm); err != nil {
		return "", err
	}
	maxLen := item.Priv.Size() - 2*sha256.Size - 2
	if len(plaintext) > maxLen {
		return "", fmt.Errorf("明文超过公钥加密上限（%d 字节）", maxLen)
	}
	cipherText, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &item.Priv.PublicKey, plaintext, nil)
	if err != nil {
		return "", fmt.Errorf("公钥加密失败: %w", err)
	}
	return base64.StdEncoding.EncodeToString(cipherText), nil
}

// DecryptAsymmetric 体验页：用配置密钥环中指定条目的私钥解密 base64 密文
// （模拟服务端解密 key_cipher 的动作），返回明文。algorithm 须与密钥条目
// 配对算法严格一致，且为已实现算法。
func (c *Crypto) DecryptAsymmetric(protocol, keyID, algorithm, cipherTextB64 string) ([]byte, error) {
	item := c.protocolState(protocol).keys.Get(keyID)
	if item == nil {
		return nil, fmt.Errorf("未知的密钥 ID %q", keyID)
	}
	if err := checkAsymmetricPairing(keyID, item, algorithm); err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(cipherTextB64)
	if err != nil {
		return nil, errors.New("密文非 base64 编码")
	}
	plain, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, item.Priv, raw, nil)
	if err != nil {
		return nil, errors.New("私钥解密失败（密文或密钥不匹配）")
	}
	return plain, nil
}

// checkAsymmetricPairing 校验请求算法与密钥条目配对算法严格一致，且为已实现
// 的非对称算法（当前仅 RSA 系；keyring 条目均由 RSA 私钥加载而来）。
func checkAsymmetricPairing(keyID string, item *crypto.KeyItem, algorithm string) error {
	if algorithm == "" {
		return errors.New("非对称算法未声明")
	}
	if item.Algorithm != algorithm {
		return fmt.Errorf("密钥 %q 算法配对不匹配（条目 %q，请求 %q）", keyID, item.Algorithm, algorithm)
	}
	if !slices.Contains(crypto.SupportedAsymmetricAlgorithms, algorithm) {
		return fmt.Errorf("非对称算法 %q 尚未实现", algorithm)
	}
	return nil
}

// EnvelopeStep 信封模拟的步骤记录。
type EnvelopeStep struct {
	Name   string `json:"name"`
	Detail string `json:"detail,omitempty"`
	Value  string `json:"value,omitempty"`
}

// EnvelopeSimulation 信封全链路模拟结果（客户端 → 服务端 → 响应 → 客户端验证）；
// Error 非空表示服务端管道拒绝了该信封（如白名单/时间戳/验签失败）。
type EnvelopeSimulation struct {
	Steps            []EnvelopeStep    `json:"steps"`
	RequestHeaders   map[string]string `json:"request_headers"`   // 请求 header 信封键值集（材料进 header，body 只留密文/空）
	ResponseEnvelope string            `json:"response_envelope"` // 响应信封 JSON（响应侧仍为 body 信封）
	Verified         bool              `json:"verified"`
	Error            string            `json:"error,omitempty"`
}

// 信封模拟的演示请求要素：签名串含 method|path|query 请求要素，模拟以
// POST /v1/echo（无 query）报文参与签名与验证。
const (
	simMethod = "POST"
	simPath   = "/v1/echo"
)

// SimulateEnvelope 信封全链路模拟：用配置密钥环的公钥在内存中扮演"客户端"
// （生成 kD/kE → 按 symmetric 算法加密请求体 → 按 asymmetric 算法分发密钥 →
// HMAC 签名，材料进 header），随后走真实服务端验证解密管道（openHeaderEnvelope：
// 白名单 + 时间戳 + 算法配对 + RSA + 验签 + AES-GCM），再用 kE 加密响应、
// 客户端解密比对，逐步返回中间产物。asymmetric 须与密钥条目配对算法严格一致；
// symmetric 当前仅实现 aes-256-gcm。
func (c *Crypto) SimulateEnvelope(protocol, keyID, asymmetric, symmetric string, plaintext []byte) (*EnvelopeSimulation, error) {
	s := c.protocolState(protocol)
	item := s.keys.Get(keyID)
	if item == nil {
		return nil, fmt.Errorf("未知的密钥 ID %q", keyID)
	}
	if err := checkAsymmetricPairing(keyID, item, asymmetric); err != nil {
		return nil, err
	}
	if symmetric == "" {
		return nil, errors.New("对称算法未声明")
	}
	if !slices.Contains(crypto.SupportedSymmetricAlgorithms, symmetric) {
		return nil, fmt.Errorf("对称算法 %q 尚未实现", symmetric)
	}
	sim := &EnvelopeSimulation{Verified: false}
	add := func(name, detail, value string) {
		sim.Steps = append(sim.Steps, EnvelopeStep{Name: name, Detail: detail, Value: value})
	}

	// 客户端侧：密钥生成 → 加密 → 分发 → 签名（材料进 header）
	keys, err := crypto.NewKeyPair()
	if err != nil {
		return nil, err
	}
	add("① 客户端生成随机密钥", "kD 解密请求体 / kE 加密响应体，各 32 字节，每请求一次",
		fmt.Sprintf("kD(base64)=%s\nkE(base64)=%s", b64(keys.Decrypt), b64(keys.Encrypt)))
	headers, body, err := crypto.SignHeaderEnvelope(simMethod, simPath, "", plaintext, keys, &item.Priv.PublicKey, keyID)
	if err != nil {
		return nil, err
	}
	add("② 客户端加密请求体", fmt.Sprintf("%s(kD)，iv 随机 12 字节；body 只留密文二进制（GET 场景 body 为空、不发 iv）", symmetric),
		fmt.Sprintf("iv(base64)=%s\nbody密文(base64示意)=%s", headers.Get(crypto.HeaderIV), b64(body)))
	add("③ 客户端分发密钥", fmt.Sprintf("%s(%s 公钥) 加密 JSON{d,e}，一次分发两把（key_cipher 进 header）", asymmetric, keyID),
		fmt.Sprintf("key_id=%s\nkey_algorithm=%s\nkey_cipher(base64)=%s",
			headers.Get(crypto.HeaderKeyID), headers.Get(crypto.HeaderKeyAlgorithm), headers.Get(crypto.HeaderKeyCipher)))
	add("④ 客户端签名", fmt.Sprintf("HMAC-SHA256(kD)，签名串（canonical string）按实际请求 %s %s 重建，payload_hash 覆盖 body 原始字节",
		simMethod, simPath),
		fmt.Sprintf("%s\nsignature(base64)=%s",
			crypto.HeaderSignatureString(simMethod, simPath, "",
				headers.Get(crypto.HeaderKeyID), headers.Get(crypto.HeaderKeyAlgorithm), headers.Get(crypto.HeaderAlgorithm),
				headers.Get(crypto.HeaderIV), headers.Get(crypto.HeaderTimestamp), body),
			headers.Get(crypto.HeaderSignature)))
	sim.RequestHeaders = map[string]string{}
	for k, vs := range headers {
		if len(vs) > 0 {
			sim.RequestHeaders[k] = vs[0]
		}
	}
	add("⑤ 客户端发出信封", "信封材料进 header（X-Envelope-*），body 只留密文（POST）或为空（GET）", indentJSON(sim.RequestHeaders))

	// 服务端侧：真实验证解密管道（openHeaderEnvelope 与线上管道一致）
	add("⑥ 服务端验证与解密", "时间戳防重放 → 对称/非对称白名单 → key_id 选钥算法配对 → RSA 解密钥 → HMAC 验签（method|path|query|iv|timestamp|payload_hash）→ AES-GCM 解密", "")
	req, err := http.NewRequest(simMethod, simPath, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header = headers
	plainReq, gotKeys, simErr := openHeaderEnvelope(s, req, body)
	if simErr != nil {
		add("⑦ 服务端拒绝", "信封未通过验证", simErr.Error())
		sim.Error = simErr.Error()
		return sim, nil
	}
	add("⑦ 服务端解出密钥与明文", "kD/kE 经 RSA 解出，请求体解密成功（密钥挂 *http.Request stash）",
		fmt.Sprintf("plaintext=%s", plainReq))

	// 响应侧：kE 加密 + 签名，客户端解密比对（响应侧零改动，仍为 body 信封）
	respEnv, err := crypto.SealResponseEnvelope(plainReq, gotKeys)
	if err != nil {
		return sim, err
	}
	respJSON, err := json.Marshal(respEnv)
	if err != nil {
		return sim, err
	}
	sim.ResponseEnvelope = string(indentRaw(respJSON))
	add("⑧ 服务端加密响应", fmt.Sprintf("%s(kE) + HMAC-SHA256(kE) 签名（覆盖 algorithm|iv|timestamp|ciphertext），响应信封仍在 body", symmetric),
		fmt.Sprintf("iv(base64)=%s\nciphertext(base64)=%s\nsignature(base64)=%s", respEnv.IV, respEnv.CipherText, respEnv.Signature))
	plainResp, err := crypto.OpenResponseEnvelope(respEnv, gotKeys, s.window)
	if err != nil {
		return sim, err
	}
	add("⑨ 客户端解密响应", "kE 解密响应信封", fmt.Sprintf("plaintext=%s", plainResp))
	sim.Verified = bytes.Equal(plaintext, plainReq) && bytes.Equal(plaintext, plainResp)
	add("⑩ 交互验证", "客户端原文 = 服务端解密 = 响应解密", fmt.Sprintf("verified=%v", sim.Verified))
	return sim, nil
}

// indentJSON 缩进序列化（体验页展示用）；失败时退化为紧凑 JSON。
func indentJSON(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("%v", v)
	}
	return string(indentRaw(data))
}

// indentRaw 缩进 JSON 原始字节；失败时原样返回。
func indentRaw(data []byte) []byte {
	var buf bytes.Buffer
	if err := json.Indent(&buf, data, "", "  "); err != nil {
		return data
	}
	return buf.Bytes()
}

// b64 base64(std) 编码快捷函数。
func b64(data []byte) string {
	return base64.StdEncoding.EncodeToString(data)
}
