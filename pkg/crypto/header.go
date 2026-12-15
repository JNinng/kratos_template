// HTTP 链路 v2 信封：材料进 header，body 只留密文/空。信封判定为「存在任一
// X-Envelope-* header」，必需集按请求形态定（POST 七项齐全，GET 不发 iv）；
// 全部缺失视为明文请求，半缺视为非法信封拒绝。

package crypto

import (
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// 信封 header 常量（统一前缀 X-Envelope-，判定规则：任一存在即信封请求）。
const (
	HeaderEnvelopePrefix = "X-Envelope-"
	// HeaderKeyID 选钥 id（信封 key_id 语义不变）。
	HeaderKeyID = "X-Envelope-Key-Id"
	// HeaderKeyAlgorithm 非对称算法（防借壳声明，须与密钥条目配对严格一致）。
	HeaderKeyAlgorithm = "X-Envelope-Key-Algorithm"
	// HeaderAlgorithm 对称算法；none = 仅签名明文。
	HeaderAlgorithm = "X-Envelope-Algorithm"
	// HeaderKeyCipher base64(RSA-OAEP(JSON{d,e}))。
	HeaderKeyCipher = "X-Envelope-Key-Cipher"
	// HeaderIV base64(AES-GCM iv, 12B)；GET（无 body 请求）不发，出现非空值即非法信封。
	HeaderIV = "X-Envelope-Iv"
	// HeaderTimestamp Unix 秒（十进制字符串）。
	HeaderTimestamp = "X-Envelope-Timestamp"
	// HeaderSignature base64(HMAC-SHA256(kD, 签名串))。
	HeaderSignature = "X-Envelope-Signature"
)

// HeaderEnvelope v2 HTTP 请求信封材料（全部位于请求 header，body 只留密文
// 或为空）。IV/Timestamp 以 header 原样字符串（base64/十进制）承载，签名的
// 即这些原样值。
type HeaderEnvelope struct {
	KeyID        string
	KeyAlgorithm string
	Algorithm    string
	KeyCipher    string
	IV           string
	Timestamp    string
	Signature    string
}

// Headers 输出为 http.Header（客户端构造请求时逐项写入）。
func (e *HeaderEnvelope) Headers() http.Header {
	h := http.Header{}
	h.Set(HeaderKeyID, e.KeyID)
	h.Set(HeaderKeyAlgorithm, e.KeyAlgorithm)
	h.Set(HeaderAlgorithm, e.Algorithm)
	h.Set(HeaderKeyCipher, e.KeyCipher)
	h.Set(HeaderIV, e.IV)
	h.Set(HeaderTimestamp, e.Timestamp)
	h.Set(HeaderSignature, e.Signature)
	return h
}

// HasEnvelopeHeader 判断请求是否为信封请求：存在任一 X-Envelope-* header
// 即是；全部缺失视为明文请求（受 none 门控），半缺由 OpenHeaderEnvelope
// 按非法信封拒绝。
func HasEnvelopeHeader(h http.Header) bool {
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), strings.ToLower(HeaderEnvelopePrefix)) {
			return true
		}
	}
	return false
}

// methodHasBody HTTP 方法是否携带请求 body（GET/HEAD 无 body，必需集不含 iv）。
func methodHasBody(method string) bool {
	return method != http.MethodGet && method != http.MethodHead
}

// CanonicalQuery 规范化 query：参数按 key 升序排序（key 相同按 value 升序），
// k=v 用 & 连接，无 query 为空串。签名串两侧独立重建时均须使用本函数，
// 不能直接用 RawQuery 原样（避免参数顺序差异导致验签失败）。
func CanonicalQuery(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		// 非法 query 无法规范化，原样参与签名（两侧一致，验签失败兜底）
		return rawQuery
	}
	type kv struct{ k, v string }
	pairs := make([]kv, 0, len(values))
	for k, vs := range values {
		for _, v := range vs {
			pairs = append(pairs, kv{k, v})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	var b strings.Builder
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(url.QueryEscape(p.k))
		b.WriteByte('=')
		b.WriteString(url.QueryEscape(p.v))
	}
	return b.String()
}

// HeaderSignatureString 构造 v2 请求签名串（canonical string）：
//
//	method|path|query|key_id|key_algorithm|algorithm|iv|timestamp|payload_hash
//
// method 为大写 HTTP 方法；path 为 r.URL.Path 原样；query 为 canonical query
// （CanonicalQuery）；iv 为 header 值原样（base64 字符串），GET 无 iv 以空串
// 占位；payload_hash 为小写 hex 的 SHA-256(body 原始字节)，空 body = SHA-256
// of empty。各要素不做额外转义（key_id 等值来自受控配置，query 规范化后
// =、& 语义固定）。body 完整性由 v1 的「ciphertext 在签名串里」改为
// 「payload_hash 在签名串里」，强度等价。
func HeaderSignatureString(method, path, rawQuery, keyID, keyAlgorithm, algorithm, iv, timestamp string, payload []byte) string {
	payloadHash := fmt.Sprintf("%x", sha256.Sum256(payload))
	return strings.Join([]string{
		method, path, CanonicalQuery(rawQuery),
		keyID, keyAlgorithm, algorithm,
		iv, timestamp, payloadHash,
	}, "|")
}

// signHeaderEnvelope 计算 header 信封签名（HMAC-SHA256，kD）。
func signHeaderEnvelope(key []byte, method, path, rawQuery string, env *HeaderEnvelope, payload []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(HeaderSignatureString(method, path, rawQuery,
		env.KeyID, env.KeyAlgorithm, env.Algorithm, env.IV, env.Timestamp, payload)))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// verifyHeaderEnvelopeSignature 常量时间比较校验 header 信封签名。
func verifyHeaderEnvelopeSignature(key []byte, method, path, rawQuery string, env *HeaderEnvelope, payload []byte) bool {
	expected := signHeaderEnvelope(key, method, path, rawQuery, env, payload)
	return subtle.ConstantTimeCompare([]byte(expected), []byte(env.Signature)) == 1
}

// buildHeaderEnvelope 客户端侧构造 header 信封的共用实现：RSA 分发两把密钥，
// 加密形态（aes-256-gcm）生成 iv 并加密 payload 作为 body，明文签名形态
// （none）body 即 payload 原样（不发 iv），随后以 kD 对签名串（method|path|
// query|key_id|key_algorithm|algorithm|iv|timestamp|payload_hash，取自实际
// 请求要素）签名。返回信封 header 与请求 body。keyAlgorithm 取
// AlgorithmRSAOAEP（当前唯一实现的非对称算法，须与服务端密钥条目配对一致）。
func buildHeaderEnvelope(method, path, rawQuery string, payload []byte, keys *KeyPair, pub *rsa.PublicKey, keyID, algorithm string) (http.Header, []byte, error) {
	if keyID == "" {
		return nil, nil, errors.New("crypto: key_id 不能为空")
	}
	if keys == nil || len(keys.Decrypt) != KeySize || len(keys.Encrypt) != KeySize {
		return nil, nil, errors.New("crypto: 对称密钥长度必须为 32 字节")
	}
	if !methodHasBody(method) && len(payload) > 0 {
		return nil, nil, fmt.Errorf("crypto: %s 请求不携带 body，payload 必须为空", method)
	}
	keyCipher, err := EncryptKeys(pub, keys)
	if err != nil {
		return nil, nil, err
	}
	env := &HeaderEnvelope{
		KeyID:        keyID,
		KeyAlgorithm: AlgorithmRSAOAEP,
		Algorithm:    algorithm,
		KeyCipher:    keyCipher,
	}
	var body []byte
	switch algorithm {
	case AlgorithmAESGCM:
		if methodHasBody(method) {
			iv, err := NewIV()
			if err != nil {
				return nil, nil, err
			}
			cipherText, err := Encrypt(payload, keys.Decrypt, iv)
			if err != nil {
				return nil, nil, err
			}
			env.IV = base64.StdEncoding.EncodeToString(iv)
			body = cipherText
		}
		// 无 body 方法（GET/HEAD）：信封仅签名，必需集不含 iv，body 为空
	case AlgorithmNone:
		// 仅签名明文：body 即 payload 原样，不发 iv
		body = payload
	default:
		return nil, nil, fmt.Errorf("crypto: 对称算法 %q 的内容加密尚未实现", algorithm)
	}
	env.Timestamp = strconv.FormatInt(time.Now().Unix(), 10)
	// 签名覆盖实际传输的 body 字节（payload_hash 语义：POST 为密文，GET 为空，
	// none 为明文原样），与服务端按请求 body 重建签名串严格一致
	env.Signature = signHeaderEnvelope(keys.Decrypt, method, path, rawQuery, env, body)
	return env.Headers(), body, nil
}

// SignHeaderEnvelope 客户端侧构造加密 header 信封（algorithm=aes-256-gcm）：
// 生成 iv、AES-256-GCM 加密 payload 作为请求 body、RSA 加密两把密钥并以 kD
// 完成签名（签名串含 method|path|query 请求要素与 payload_hash）。返回信封
// header 与请求 body（POST 为密文二进制；GET 等 methodHasBody 为假的请求
// payload 须为空，body 返回 nil）。keyID 为所用服务端公钥的 ID。
func SignHeaderEnvelope(method, path, rawQuery string, payload []byte, keys *KeyPair, pub *rsa.PublicKey, keyID string) (http.Header, []byte, error) {
	return buildHeaderEnvelope(method, path, rawQuery, payload, keys, pub, keyID, AlgorithmAESGCM)
}

// SignPlainHeaderEnvelope 客户端侧构造明文签名 header 信封
// （algorithm=none，仅签名明文）：body 即 payload 原样，不发 iv，签名覆盖
// 明文 payload_hash。服务端要求 none 在对称算法白名单内才放行。
func SignPlainHeaderEnvelope(method, path, rawQuery string, payload []byte, keys *KeyPair, pub *rsa.PublicKey, keyID string) (http.Header, []byte, error) {
	return buildHeaderEnvelope(method, path, rawQuery, payload, keys, pub, keyID, AlgorithmNone)
}

// parseHeaderEnvelope 从请求 header 解析信封并校验必需集：key_id/key_algorithm/
// algorithm/key_cipher/timestamp/signature 恒必需；iv 仅「携带 body 的方法 +
// 加密算法」必需，GET/none 模式出现非空值同样拒绝（避免服务端忽略/采用的歧义）。
func parseHeaderEnvelope(method string, header http.Header) (*HeaderEnvelope, error) {
	env := &HeaderEnvelope{
		KeyID:        header.Get(HeaderKeyID),
		KeyAlgorithm: header.Get(HeaderKeyAlgorithm),
		Algorithm:    header.Get(HeaderAlgorithm),
		KeyCipher:    header.Get(HeaderKeyCipher),
		IV:           header.Get(HeaderIV),
		Timestamp:    header.Get(HeaderTimestamp),
		Signature:    header.Get(HeaderSignature),
	}
	for _, f := range []struct{ name, value string }{
		{HeaderKeyID, env.KeyID},
		{HeaderKeyAlgorithm, env.KeyAlgorithm},
		{HeaderAlgorithm, env.Algorithm},
		{HeaderKeyCipher, env.KeyCipher},
		{HeaderTimestamp, env.Timestamp},
		{HeaderSignature, env.Signature},
	} {
		if f.value == "" {
			return nil, fmt.Errorf("crypto: 信封 header %s 缺失", f.name)
		}
	}
	ivRequired := methodHasBody(method) && env.Algorithm != AlgorithmNone
	if ivRequired && env.IV == "" {
		return nil, fmt.Errorf("crypto: 信封 header %s 缺失", HeaderIV)
	}
	if !ivRequired && env.IV != "" {
		return nil, fmt.Errorf("crypto: %s 请求不应携带非空 %s", method, HeaderIV)
	}
	return env, nil
}

// OpenHeaderEnvelope 服务端侧验证并解 v2 HTTP header 信封，返回明文与两把
// 密钥（kE 供响应加密复用）；验证顺序：必需集完整性 → 时间戳窗口 → 按
// key_id 选条目 → 非对称算法配对一致性（防借壳）→ RSA 解出两把密钥 →
// HMAC 验签（签名串按 method/path/query 实际请求要素与 payload_hash 重建，
// 服务端不信任 header 以外的任何来源）→ AES-GCM 解密。algorithm 为 none
// 时 body 即已验签明文（无加密，不发 iv），body 为空时明文为空。
// 对称/非对称白名单由调用方（middleware）先行校验后传入。
// method/path/rawQuery/payload 取自实际请求（payload 为 body 原始字节，
// POST 为密文二进制，GET 为空）。
func OpenHeaderEnvelope(method, path, rawQuery string, payload []byte, header http.Header, ring *KeyRing, window time.Duration) ([]byte, *KeyPair, error) {
	env, err := parseHeaderEnvelope(method, header)
	if err != nil {
		return nil, nil, err
	}
	if env.Algorithm != AlgorithmAESGCM && env.Algorithm != AlgorithmNone {
		return nil, nil, fmt.Errorf("crypto: 不支持的内容算法 %q", env.Algorithm)
	}
	timestamp, err := strconv.ParseInt(env.Timestamp, 10, 64)
	if err != nil {
		return nil, nil, errors.New("crypto: 时间戳非法")
	}
	if !VerifyTimestamp(timestamp, window) {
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
	if !verifyHeaderEnvelopeSignature(keys.Decrypt, method, path, rawQuery, env, payload) {
		return nil, nil, errors.New("crypto: 签名校验失败")
	}
	// none 模式 body 即明文；空 body（GET）明文为空，无需解密
	if env.Algorithm == AlgorithmNone || len(payload) == 0 {
		return payload, keys, nil
	}
	iv, err := base64.StdEncoding.DecodeString(env.IV)
	if err != nil {
		return nil, nil, errors.New("crypto: iv 非 base64 编码")
	}
	plain, err := Decrypt(payload, keys.Decrypt, iv)
	if err != nil {
		return nil, nil, err
	}
	return plain, keys, nil
}
