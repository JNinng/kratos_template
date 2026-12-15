// Package crypto 信封（envelope）加解密协议原语：混合使用 RSA-OAEP-SHA256
// （密钥分发）、HMAC-SHA256（完整性 + 防重放）与 AES-256-GCM（内容加密）。
//
// HTTP 链路（v2 header 信封，见 header.go）：信封材料（密钥分发/签名/时间戳）
// 位于请求 header（X-Envelope-*），body 只留数据密文（POST）或为空（GET）；
// 禁用 none 后所有请求（含 GET）必须携带有效信封 header。
//
// gRPC 请求与全部响应（body 信封）：整体封装为 JSON 信封，业务 proto 无需改动：
//
//	{
//	  "algorithm":     "aes-256-gcm",     // 对称算法（内容加密）
//	  "key_algorithm": "rsa-oaep-sha256", // 非对称算法（密钥分发）
//	  "key_id":        "k2026",           // 公钥 ID，服务端按此选私钥
//	  "iv":            "base64(12B)",     // AES-GCM nonce
//	  "timestamp":     1760000000,        // 秒级 Unix 时间戳，防重放
//	  "signature":     "base64",          // HMAC-SHA256(kD)，覆盖前 5 个字段 + ciphertext
//	  "key_cipher":    "base64",          // RSA-OAEP-SHA256(JSON{"d":kD,"e":kE})
//	  "ciphertext":    "base64"           // AES-256-GCM(kD) 密文
//	}
//
// gRPC 请求信封维持 body 形态（请求恒有消息体，无 HTTP GET 的缺信封载体缺口；
// codec 接口拿不到 metadata，材料进 header 不可行），验证顺序：时间戳窗口 →
// 按 key_id 选条目 → 非对称算法配对一致性（信封 key_algorithm 必须等于条目
// 算法）→ RSA 解出两把密钥 → HMAC 验签（覆盖 algorithm|key_algorithm|key_id|
// iv|timestamp|ciphertext）→ AES-GCM 解密。响应信封结构与请求一致
// （key_algorithm/key_id/key_cipher 为空，密钥复用 kE，签名覆盖 algorithm|
// iv|timestamp|ciphertext），HTTP 与 gRPC 响应同为 body 信封。算法白名单
// （对称/非对称的启停策略）由上层按配置门控，本包仅提供协议原语。
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// 支持的内容加密算法标识。
const (
	// AlgorithmNone 明文算法标识：白名单不含 none 即禁用明文请求。
	AlgorithmNone = "none"
	// AlgorithmAESGCM 默认内容加密算法：AES-256-GCM。
	AlgorithmAESGCM = "aes-256-gcm"
)

// AlgorithmRSAOAEP 默认非对称算法标识：RSA-OAEP-SHA256（密钥分发）。
const AlgorithmRSAOAEP = "rsa-oaep-sha256"

// SupportedAsymmetricAlgorithms 代码支持的密钥分发/非对称解密算法能力
// （硬编码，不受配置启停影响）；sm2 等算法引入国密库后在此追加。
var SupportedAsymmetricAlgorithms = []string{AlgorithmRSAOAEP}

// SupportedSymmetricAlgorithms 代码支持的内容加密算法能力（硬编码；
// none 仅作明文门控标识，不参与加解密体验）。
var SupportedSymmetricAlgorithms = []string{AlgorithmAESGCM}

// KeySize 对称密钥长度（字节），AES-256 要求 32 字节。
const KeySize = 32

// IVSize AES-GCM nonce 长度（字节）。
const IVSize = 12

// Envelope 请求/响应体信封，序列化为 JSON 后即为传输报文本体。
type Envelope struct {
	Algorithm    string `json:"algorithm"`
	KeyAlgorithm string `json:"key_algorithm,omitempty"`
	KeyID        string `json:"key_id,omitempty"`
	IV           string `json:"iv,omitempty"`
	Timestamp    int64  `json:"timestamp"`
	Signature    string `json:"signature,omitempty"`
	KeyCipher    string `json:"key_cipher,omitempty"`
	CipherText   string `json:"ciphertext,omitempty"`
}

// KeyPair 一次请求的两把对称密钥：Decrypt 解密请求体（kD）、Encrypt 加密
// 响应体（kE），均为 KeySize 字节 AES-256 密钥，由客户端每次请求随机生成。
type KeyPair struct {
	Decrypt []byte
	Encrypt []byte
}

// KeyItem 密钥环条目：非对称算法与私钥的配对。请求信封的 key_id 选钥后，
// 其 key_algorithm 必须与条目 Algorithm 严格一致（防借壳：用某密钥的 ID 却
// 声明其他算法绕过白名单门控）。
type KeyItem struct {
	Algorithm string          // 非对称算法标识（如 rsa-oaep-sha256）
	Priv      *rsa.PrivateKey // 解密私钥（当前仅支持 RSA 系算法）
}

// KeyRing 服务端密钥环：主密钥负责公钥签发，其余为轮换期旧密钥（仅解密，
// 供旧客户端平滑迁移）。经请求信封的 key_id 字段选钥。
type KeyRing struct {
	primary string
	items   map[string]*KeyItem
}

// NewKeyRing 构造密钥环：primary 必须存在于 items 且 ID 不为空。
func NewKeyRing(primary string, items map[string]*KeyItem) (*KeyRing, error) {
	if len(items) == 0 {
		return nil, errors.New("crypto: 密钥环为空")
	}
	if primary == "" {
		return nil, errors.New("crypto: 主密钥 ID 不能为空")
	}
	if _, ok := items[primary]; !ok {
		return nil, errors.New("crypto: 主密钥不存在于密钥环")
	}
	return &KeyRing{primary: primary, items: items}, nil
}

// Get 按密钥 ID 取条目；ID 为空或未知返回 nil。
func (r *KeyRing) Get(keyID string) *KeyItem {
	if r == nil || keyID == "" {
		return nil
	}
	return r.items[keyID]
}

// Primary 返回主密钥 ID。
func (r *KeyRing) Primary() string {
	if r == nil {
		return ""
	}
	return r.primary
}

// Len 返回密钥数量。
func (r *KeyRing) Len() int {
	if r == nil {
		return 0
	}
	return len(r.items)
}

// IsEnvelope 判断报文是否为加密 body 信封（gRPC 请求/全部响应侧判定）：
// 能解析出非空 algorithm 字段即视为信封，否则视为明文业务报文（算法 none /
// 未加密场景），据此放行明文请求。HTTP 请求侧不走 body 信封，判定依据是
// X-Envelope-* header（见 HasEnvelopeHeader）。
func IsEnvelope(data []byte) bool {
	if len(data) == 0 || data[0] != '{' {
		return false
	}
	var probe struct {
		Algorithm string `json:"algorithm"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return false
	}
	return probe.Algorithm != ""
}

// LoadPrivateKey 解析 PEM 编码的 RSA 私钥，支持 PKCS#8 与 PKCS#1 两种格式。
func LoadPrivateKey(pemData []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, errors.New("crypto: 私钥 PEM 格式非法")
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		rk, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("crypto: 私钥非 RSA 类型")
		}
		return rk, nil
	}
	if rk, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return rk, nil
	}
	return nil, errors.New("crypto: 私钥解析失败（支持 PKCS#8 / PKCS#1）")
}

// MarshalPublicKeyPEM 导出 PEM（PKIX）编码的 RSA 公钥，用于公钥分发接口。
func MarshalPublicKeyPEM(pub *rsa.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("crypto: 公钥序列化失败: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// GenerateRSAKey 生成 RSA 密钥对（位数建议 2048 及以上）。
func GenerateRSAKey(bits int) (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, bits)
}

// NewKeyPair 生成一次请求的两把随机对称密钥（客户端每次请求调用）。
func NewKeyPair() (*KeyPair, error) {
	keys := &KeyPair{
		Decrypt: make([]byte, KeySize),
		Encrypt: make([]byte, KeySize),
	}
	if _, err := rand.Read(keys.Decrypt); err != nil {
		return nil, fmt.Errorf("crypto: 生成解密密钥失败: %w", err)
	}
	if _, err := rand.Read(keys.Encrypt); err != nil {
		return nil, fmt.Errorf("crypto: 生成加密密钥失败: %w", err)
	}
	return keys, nil
}

// NewIV 生成 IVSize 字节随机 iv。
func NewIV() ([]byte, error) {
	iv := make([]byte, IVSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, fmt.Errorf("crypto: 生成 iv 失败: %w", err)
	}
	return iv, nil
}

// Encrypt AES-256-GCM 加密，iv 为 IVSize 字节随机数（放入信封 iv 字段），
// 返回密文（认证标签附带在密文尾部，不含 iv）。
func Encrypt(plain, key, iv []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(iv) != IVSize {
		return nil, errors.New("crypto: iv 长度必须为 12 字节")
	}
	return gcm.Seal(nil, iv, plain, nil), nil
}

// Decrypt AES-256-GCM 解密。
func Decrypt(cipherText, key, iv []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(iv) != IVSize {
		return nil, errors.New("crypto: iv 长度必须为 12 字节")
	}
	plain, err := gcm.Open(nil, iv, cipherText, nil)
	if err != nil {
		return nil, errors.New("crypto: 解密失败（密文或密钥不匹配）")
	}
	return plain, nil
}

// newGCM 构造 AES-256-GCM 实例，校验密钥长度。
func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, errors.New("crypto: 对称密钥长度必须为 32 字节")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: 构造 AES 失败: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("crypto: 构造 GCM 失败: %w", err)
	}
	return gcm, nil
}

// keyCipherPayload 信封密钥密文的明文结构（两把密钥 base64 编码）。
type keyCipherPayload struct {
	D string `json:"d"`
	E string `json:"e"`
}

// EncryptKeys 用服务端 RSA 公钥加密两把对称密钥（RSA-OAEP-SHA256，一次 RSA
// 开销同时分发 kD/kE），返回 base64 编码的 key_cipher 字段值。
func EncryptKeys(pub *rsa.PublicKey, keys *KeyPair) (string, error) {
	if len(keys.Decrypt) != KeySize || len(keys.Encrypt) != KeySize {
		return "", errors.New("crypto: 对称密钥长度必须为 32 字节")
	}
	payload, err := json.Marshal(keyCipherPayload{
		D: base64.StdEncoding.EncodeToString(keys.Decrypt),
		E: base64.StdEncoding.EncodeToString(keys.Encrypt),
	})
	if err != nil {
		return "", err
	}
	cipherText, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, payload, nil)
	if err != nil {
		return "", fmt.Errorf("crypto: RSA 加密密钥失败: %w", err)
	}
	return base64.StdEncoding.EncodeToString(cipherText), nil
}

// DecryptKeys 解出 key_cipher 中的两把对称密钥。
func DecryptKeys(priv *rsa.PrivateKey, keyCipher string) (*KeyPair, error) {
	raw, err := base64.StdEncoding.DecodeString(keyCipher)
	if err != nil {
		return nil, errors.New("crypto: key_cipher 非 base64 编码")
	}
	payload, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, priv, raw, nil)
	if err != nil {
		return nil, errors.New("crypto: key_cipher RSA 解密失败")
	}
	var kc keyCipherPayload
	if err := json.Unmarshal(payload, &kc); err != nil {
		return nil, errors.New("crypto: key_cipher 明文结构非法")
	}
	kd, err1 := base64.StdEncoding.DecodeString(kc.D)
	ke, err2 := base64.StdEncoding.DecodeString(kc.E)
	if err1 != nil || err2 != nil || len(kd) != KeySize || len(ke) != KeySize {
		return nil, errors.New("crypto: key_cipher 密钥内容非法")
	}
	return &KeyPair{Decrypt: kd, Encrypt: ke}, nil
}

// signResponse 计算响应签名（HMAC-SHA256，kE）：覆盖算法标识、iv、时间戳与密文。
func signResponse(key []byte, algorithm, iv string, timestamp int64, cipherText string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(algorithm))
	mac.Write([]byte{'|'})
	mac.Write([]byte(iv))
	mac.Write([]byte{'|'})
	mac.Write([]byte(strconv.FormatInt(timestamp, 10)))
	mac.Write([]byte{'|'})
	mac.Write([]byte(cipherText))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// verifyResponseSignature 常量时间比较校验响应签名，防时序侧信道。
func verifyResponseSignature(key []byte, algorithm, iv string, timestamp int64, cipherText, signature string) bool {
	expected := signResponse(key, algorithm, iv, timestamp, cipherText)
	return subtle.ConstantTimeCompare([]byte(expected), []byte(signature)) == 1
}

// signRequest 计算请求签名（HMAC-SHA256，kD）：在响应签名覆盖范围基础上
// 追加 key_algorithm 与 key_id，防止密钥选路字段被篡改。
func signRequest(key []byte, algorithm, keyAlgorithm, keyID, iv string, timestamp int64, cipherText string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(algorithm))
	mac.Write([]byte{'|'})
	mac.Write([]byte(keyAlgorithm))
	mac.Write([]byte{'|'})
	mac.Write([]byte(keyID))
	mac.Write([]byte{'|'})
	mac.Write([]byte(iv))
	mac.Write([]byte{'|'})
	mac.Write([]byte(strconv.FormatInt(timestamp, 10)))
	mac.Write([]byte{'|'})
	mac.Write([]byte(cipherText))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// verifyRequestSignature 常量时间比较校验请求签名。
func verifyRequestSignature(key []byte, algorithm, keyAlgorithm, keyID, iv string, timestamp int64, cipherText, signature string) bool {
	expected := signRequest(key, algorithm, keyAlgorithm, keyID, iv, timestamp, cipherText)
	return subtle.ConstantTimeCompare([]byte(expected), []byte(signature)) == 1
}

// VerifyTimestamp 校验秒级 Unix 时间戳是否落在 window 窗口内（防重放）。
func VerifyTimestamp(timestamp int64, window time.Duration) bool {
	diff := time.Since(time.Unix(timestamp, 0))
	if diff < 0 {
		diff = -diff
	}
	return diff <= window
}

// NewRequestEnvelope 客户端侧构造加密 body 信封（gRPC 请求沿用 v1 形态）：
// 生成 iv、按 symAlgorithm 加密请求体（当前仅实现 aes-256-gcm）、RSA 加密
// 两把密钥并以 kD 完成签名（覆盖 algorithm|key_algorithm|key_id|iv|timestamp|
// ciphertext）。keyID 为所用服务端公钥的 ID，keyAlgorithm 为非对称算法标识，
// symAlgorithm 为对称算法标识，均不可为空。HTTP 请求侧请改用 SignHeaderEnvelope。
func NewRequestEnvelope(plain []byte, keys *KeyPair, pub *rsa.PublicKey, keyID, keyAlgorithm, symAlgorithm string) (*Envelope, error) {
	if keyID == "" {
		return nil, errors.New("crypto: key_id 不能为空")
	}
	if keyAlgorithm == "" {
		return nil, errors.New("crypto: key_algorithm 不能为空")
	}
	if symAlgorithm == "" {
		return nil, errors.New("crypto: algorithm 不能为空")
	}
	if symAlgorithm != AlgorithmAESGCM {
		return nil, fmt.Errorf("crypto: 对称算法 %q 的内容加密尚未实现", symAlgorithm)
	}
	iv, err := NewIV()
	if err != nil {
		return nil, err
	}
	cipherText, err := Encrypt(plain, keys.Decrypt, iv)
	if err != nil {
		return nil, err
	}
	keyCipher, err := EncryptKeys(pub, keys)
	if err != nil {
		return nil, err
	}
	env := &Envelope{
		Algorithm:    symAlgorithm,
		KeyAlgorithm: keyAlgorithm,
		KeyID:        keyID,
		IV:           base64.StdEncoding.EncodeToString(iv),
		Timestamp:    time.Now().Unix(),
		KeyCipher:    keyCipher,
		CipherText:   base64.StdEncoding.EncodeToString(cipherText),
	}
	env.Signature = signRequest(keys.Decrypt, env.Algorithm, env.KeyAlgorithm, env.KeyID, env.IV, env.Timestamp, env.CipherText)
	return env, nil
}

// OpenRequestEnvelope 服务端侧解 body 请求信封（gRPC 链路沿用），返回明文与
// 两把密钥（kE 供响应加密复用）；验证顺序：时间戳窗口 → 按 key_id 选条目 →
// 非对称算法配对一致性（信封 key_algorithm 必须等于条目算法）→ RSA 解密钥 →
// HMAC 验签 → AES-GCM 解密。HTTP 请求侧请改用 OpenHeaderEnvelope。
func OpenRequestEnvelope(env *Envelope, ring *KeyRing, window time.Duration) ([]byte, *KeyPair, error) {
	if env == nil {
		return nil, nil, errors.New("crypto: 信封为空")
	}
	if env.Algorithm != AlgorithmAESGCM {
		return nil, nil, fmt.Errorf("crypto: 不支持的加密算法 %q", env.Algorithm)
	}
	if !VerifyTimestamp(env.Timestamp, window) {
		return nil, nil, errors.New("crypto: 时间戳超出防重放窗口")
	}
	item := ring.Get(env.KeyID)
	if item == nil {
		return nil, nil, fmt.Errorf("crypto: 未知的密钥 ID %q", env.KeyID)
	}
	if item.Algorithm != env.KeyAlgorithm {
		return nil, nil, fmt.Errorf("crypto: 密钥 %q 算法配对不匹配（条目 %q，信封 %q）",
			env.KeyID, item.Algorithm, env.KeyAlgorithm)
	}
	keys, err := DecryptKeys(item.Priv, env.KeyCipher)
	if err != nil {
		return nil, nil, err
	}
	cipherText, err := base64.StdEncoding.DecodeString(env.CipherText)
	if err != nil {
		return nil, nil, errors.New("crypto: ciphertext 非 base64 编码")
	}
	iv, err := base64.StdEncoding.DecodeString(env.IV)
	if err != nil {
		return nil, nil, errors.New("crypto: iv 非 base64 编码")
	}
	if !verifyRequestSignature(keys.Decrypt, env.Algorithm, env.KeyAlgorithm, env.KeyID, env.IV, env.Timestamp, env.CipherText, env.Signature) {
		return nil, nil, errors.New("crypto: 签名校验失败")
	}
	plain, err := Decrypt(cipherText, keys.Decrypt, iv)
	if err != nil {
		return nil, nil, err
	}
	return plain, keys, nil
}

// SealResponseEnvelope 服务端侧构造加密响应信封（kE 加密并以 kE 签名）。
func SealResponseEnvelope(plain []byte, keys *KeyPair) (*Envelope, error) {
	iv, err := NewIV()
	if err != nil {
		return nil, err
	}
	cipherText, err := Encrypt(plain, keys.Encrypt, iv)
	if err != nil {
		return nil, err
	}
	env := &Envelope{
		Algorithm:  AlgorithmAESGCM,
		IV:         base64.StdEncoding.EncodeToString(iv),
		Timestamp:  time.Now().Unix(),
		CipherText: base64.StdEncoding.EncodeToString(cipherText),
	}
	env.Signature = signResponse(keys.Encrypt, env.Algorithm, env.IV, env.Timestamp, env.CipherText)
	return env, nil
}

// OpenResponseEnvelope 客户端侧解响应信封（时间戳窗口 + HMAC(kE) 验签 +
// AES-GCM 解密），与请求侧验证顺序一致。
func OpenResponseEnvelope(env *Envelope, keys *KeyPair, window time.Duration) ([]byte, error) {
	if env == nil {
		return nil, errors.New("crypto: 信封为空")
	}
	if env.Algorithm != AlgorithmAESGCM {
		return nil, fmt.Errorf("crypto: 不支持的加密算法 %q", env.Algorithm)
	}
	if !VerifyTimestamp(env.Timestamp, window) {
		return nil, errors.New("crypto: 时间戳超出防重放窗口")
	}
	cipherText, err := base64.StdEncoding.DecodeString(env.CipherText)
	if err != nil {
		return nil, errors.New("crypto: ciphertext 非 base64 编码")
	}
	iv, err := base64.StdEncoding.DecodeString(env.IV)
	if err != nil {
		return nil, errors.New("crypto: iv 非 base64 编码")
	}
	if !verifyResponseSignature(keys.Encrypt, env.Algorithm, env.IV, env.Timestamp, env.CipherText, env.Signature) {
		return nil, errors.New("crypto: 签名校验失败")
	}
	return Decrypt(cipherText, keys.Encrypt, iv)
}
