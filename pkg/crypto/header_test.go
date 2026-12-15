package crypto

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// mustSignHeaderEnvelope 构造加密 header 信封（默认主密钥）。
func mustSignHeaderEnvelope(t *testing.T, method, path, rawQuery string, payload []byte, keys *KeyPair) (http.Header, []byte) {
	t.Helper()
	h, body, err := SignHeaderEnvelope(method, path, rawQuery, payload, keys, &testPriv.PublicKey, testKeyID)
	if err != nil {
		t.Fatalf("构造 header 信封失败: %v", err)
	}
	return h, body
}

// mustOpenHeaderEnvelope 服务端验证解密（默认主密钥环）。
func mustOpenHeaderEnvelope(t *testing.T, method, path, rawQuery string, payload []byte, header http.Header) ([]byte, *KeyPair) {
	t.Helper()
	plain, keys, err := OpenHeaderEnvelope(method, path, rawQuery, payload, header, testRing, 300*time.Second)
	if err != nil {
		t.Fatalf("解 header 信封失败: %v", err)
	}
	return plain, keys
}

// resignHeaderEnvelope 以给定字段重建签名（篡改后重签，测试选路字段篡改
// 到达协议校验环节的拒绝行为）。
func resignHeaderEnvelope(t *testing.T, key []byte, method, path, rawQuery string, header http.Header, payload []byte) string {
	t.Helper()
	env := &HeaderEnvelope{
		KeyID:        header.Get(HeaderKeyID),
		KeyAlgorithm: header.Get(HeaderKeyAlgorithm),
		Algorithm:    header.Get(HeaderAlgorithm),
		IV:           header.Get(HeaderIV),
		Timestamp:    header.Get(HeaderTimestamp),
	}
	sig := signHeaderEnvelope(key, method, path, rawQuery, env, payload)
	header.Set(HeaderSignature, sig)
	return sig
}

func TestCanonicalQuery(t *testing.T) {
	// 无序 query 两侧一致重建：参数按 key 升序，key 相同按 value 升序
	if got := CanonicalQuery("b=2&a=1"); got != "a=1&b=2" {
		t.Fatalf("CanonicalQuery = %q, want a=1&b=2", got)
	}
	if got := CanonicalQuery("b=2&b=1&a=1"); got != "a=1&b=1&b=2" {
		t.Fatalf("CanonicalQuery = %q, want a=1&b=1&b=2", got)
	}
	if got := CanonicalQuery(""); got != "" {
		t.Fatalf("空 query = %q, want 空串", got)
	}
	// 非法 query 原样返回（两侧一致，验签失败兜底）
	if got := CanonicalQuery("%zz=1"); got != "%zz=1" {
		t.Fatalf("非法 query = %q, want 原样", got)
	}
	// 客户端与服务端对同一 RawQuery 独立重建结果一致
	raw := "name=%E4%B8%AD%E6%96%87&page=2&size=10&flag"
	if CanonicalQuery(raw) != CanonicalQuery("size=10&page=2&flag&name=%E4%B8%AD%E6%96%87") {
		t.Fatal("同参数不同顺序的规范化结果应一致")
	}
}

func TestHeaderSignatureStringPlaceholders(t *testing.T) {
	// 空 body = SHA-256 of empty 固定值（e3b0c442...），无需特判
	sig := HeaderSignatureString("GET", "/v1/ping", "", testKeyID, AlgorithmRSAOAEP, AlgorithmAESGCM, "", "1760000000", nil)
	wantHash := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if !strings.HasSuffix(sig, wantHash) {
		t.Fatalf("空 body hash 占位缺失: %s", sig)
	}
	if strings.Contains(sig, "|base64|") || !strings.Contains(sig, "||") {
		t.Fatalf("GET 空 iv 应以空串占位: %s", sig)
	}
	// 非空 payload hash 为小写 hex
	sig2 := HeaderSignatureString("POST", "/v1/echo", "", testKeyID, AlgorithmRSAOAEP, AlgorithmAESGCM, "iv", "1760000000", []byte("data"))
	wantHash2 := fmt.Sprintf("%x", sha256.Sum256([]byte("data")))
	if !strings.Contains(sig2, wantHash2) {
		t.Fatalf("payload hash 不正确: %s", sig2)
	}
}

func TestHasEnvelopeHeader(t *testing.T) {
	h, _ := mustSignHeaderEnvelope(t, "GET", "/v1/ping", "", nil, newTestKeys(t))
	if !HasEnvelopeHeader(h) {
		t.Fatal("信封 header 未被识别")
	}
	if HasEnvelopeHeader(http.Header{"Content-Type": {"application/json"}}) {
		t.Fatal("无 X-Envelope-* header 不应识别为信封请求")
	}
	// 小写 header 名同样命中
	if !HasEnvelopeHeader(http.Header{"x-envelope-key-id": {"k2026"}}) {
		t.Fatal("小写 X-Envelope-* header 应被识别")
	}
}

func TestHeaderEnvelopeGETRoundtrip(t *testing.T) {
	keys := newTestKeys(t)
	h, body := mustSignHeaderEnvelope(t, "GET", "/v1/ping", "a=1&b=2", nil, keys)
	if body != nil {
		t.Fatal("GET 信封不应产生 body")
	}
	if h.Get(HeaderIV) != "" {
		t.Fatalf("GET 信封不应携带 iv: %q", h.Get(HeaderIV))
	}
	plain, gotKeys := mustOpenHeaderEnvelope(t, "GET", "/v1/ping", "b=2&a=1", nil, h)
	if len(plain) != 0 {
		t.Fatalf("GET 明文应为空: %q", plain)
	}
	if !bytes.Equal(gotKeys.Decrypt, keys.Decrypt) || !bytes.Equal(gotKeys.Encrypt, keys.Encrypt) {
		t.Fatal("解出的密钥与原始密钥不一致")
	}
}

func TestHeaderEnvelopePOSTRoundtrip(t *testing.T) {
	keys := newTestKeys(t)
	plain := []byte(`{"message":"header-e2e"}`)
	h, body := mustSignHeaderEnvelope(t, "POST", "/v1/echo", "", plain, keys)
	if len(body) == 0 {
		t.Fatal("POST 信封 body 应为密文")
	}
	if !bytes.Equal(mustDecryptForTest(t, body, keys.Decrypt, h.Get(HeaderIV)), plain) {
		t.Fatal("body 密文解密后应与明文一致")
	}
	gotPlain, gotKeys := mustOpenHeaderEnvelope(t, "POST", "/v1/echo", "", body, h)
	if !bytes.Equal(gotPlain, plain) {
		t.Fatalf("POST 明文不匹配: got %s", gotPlain)
	}
	if !bytes.Equal(gotKeys.Decrypt, keys.Decrypt) || !bytes.Equal(gotKeys.Encrypt, keys.Encrypt) {
		t.Fatal("解出的密钥与原始密钥不一致")
	}
}

// mustDecryptForTest 用信封 header 的 iv 解密（测试辅助，校验 body 可解）。
func mustDecryptForTest(t *testing.T, cipherText []byte, key []byte, ivB64 string) []byte {
	t.Helper()
	iv, err := base64.StdEncoding.DecodeString(ivB64)
	if err != nil {
		t.Fatalf("iv 非 base64: %v", err)
	}
	plain, err := Decrypt(cipherText, key, iv)
	if err != nil {
		t.Fatalf("body 密文解密失败: %v", err)
	}
	return plain
}

func TestHeaderEnvelopeNoneMode(t *testing.T) {
	keys := newTestKeys(t)
	plain := []byte(`{"message":"signed-plain"}`)
	h, body, err := SignPlainHeaderEnvelope("POST", "/v1/echo", "", plain, keys, &testPriv.PublicKey, testKeyID)
	if err != nil {
		t.Fatalf("构造明文签名信封失败: %v", err)
	}
	if !bytes.Equal(body, plain) {
		t.Fatal("none 模式 body 应为明文原样")
	}
	if h.Get(HeaderIV) != "" || h.Get(HeaderAlgorithm) != AlgorithmNone {
		t.Fatal("none 模式不应携带 iv，algorithm 应为 none")
	}
	gotPlain, gotKeys := mustOpenHeaderEnvelope(t, "POST", "/v1/echo", "", body, h)
	if !bytes.Equal(gotPlain, plain) {
		t.Fatalf("none 模式明文不匹配: got %s", gotPlain)
	}
	if !bytes.Equal(gotKeys.Encrypt, keys.Encrypt) {
		t.Fatal("none 模式仍应分发 kE 供响应加密")
	}

	// none 模式 POST 携带非空 iv：非法信封拒绝
	h2, _, err := SignPlainHeaderEnvelope("POST", "/v1/echo", "", plain, keys, &testPriv.PublicKey, testKeyID)
	if err != nil {
		t.Fatalf("构造明文签名信封失败: %v", err)
	}
	h2.Set(HeaderIV, base64.StdEncoding.EncodeToString(make([]byte, IVSize)))
	if _, _, err := OpenHeaderEnvelope("POST", "/v1/echo", "", plain, h2, testRing, 300*time.Second); err == nil {
		t.Fatal("none 模式携带非空 iv 应拒绝")
	}
}

// TestHeaderEnvelopeTamperRejected 篡改逐一拒绝：改 method / path / 任一
// query 参数 / key_id / algorithm / iv / timestamp / signature / body 任一字节。
func TestHeaderEnvelopeTamperRejected(t *testing.T) {
	keys := newTestKeys(t)
	plain := []byte(`{"message":"tamper"}`)
	base, body := mustSignHeaderEnvelope(t, "POST", "/v1/echo", "a=1&b=2", plain, keys)

	// mustOpen 篡改后按给定请求要素开启信封，须被拒绝
	mustOpen := func(method, path, rawQuery string, payload []byte, header http.Header) {
		t.Helper()
		if _, _, err := OpenHeaderEnvelope(method, path, rawQuery, payload, header, testRing, 300*time.Second); err == nil {
			t.Fatal("篡改后应校验失败")
		}
	}
	freshPayload := func() []byte { return append([]byte(nil), body...) }

	// 重放场景：请求要素（method/path/query/payload）与服务端所见不一致
	mustOpen("PUT", "/v1/echo", "a=1&b=2", freshPayload(), base.Clone())
	mustOpen("POST", "/v1/other", "a=1&b=2", freshPayload(), base.Clone())
	mustOpen("POST", "/v1/echo", "a=1&b=3", freshPayload(), base.Clone())
	mustOpen("POST", "/v1/echo", "a=1", freshPayload(), base.Clone())
	mustOpen("POST", "/v1/echo", "a=1&b=2", append(freshPayload(), 0x00), base.Clone())
	tampered := freshPayload()
	tampered[0] ^= 0xFF
	mustOpen("POST", "/v1/echo", "a=1&b=2", tampered, base.Clone())
	// header 字段篡改（签名不同步）
	h := base.Clone()
	h.Set(HeaderKeyID, "unknown")
	mustOpen("POST", "/v1/echo", "a=1&b=2", freshPayload(), h)
	h = base.Clone()
	h.Set(HeaderAlgorithm, AlgorithmNone)
	mustOpen("POST", "/v1/echo", "a=1&b=2", freshPayload(), h)
	h = base.Clone()
	h.Set(HeaderIV, base64.StdEncoding.EncodeToString(make([]byte, IVSize)))
	mustOpen("POST", "/v1/echo", "a=1&b=2", freshPayload(), h)
	h = base.Clone()
	h.Set(HeaderTimestamp, "1760000000")
	mustOpen("POST", "/v1/echo", "a=1&b=2", freshPayload(), h)
	h = base.Clone()
	h.Set(HeaderSignature, strings.Repeat("A", len(h.Get(HeaderSignature))))
	mustOpen("POST", "/v1/echo", "a=1&b=2", freshPayload(), h)
	h = base.Clone()
	h.Set(HeaderKeyCipher, strings.Repeat("A", len(h.Get(HeaderKeyCipher))))
	mustOpen("POST", "/v1/echo", "a=1&b=2", freshPayload(), h)
}

// TestHeaderEnvelopeResignTamper 篡改选路字段并按真实 kD 重签：签名通过但
// 被选钥/算法校验拦截（篡改到合法 ID 也只会选到轮换期合法私钥，不存在绕过面）。
func TestHeaderEnvelopeResignTamper(t *testing.T) {
	keys := newTestKeys(t)
	plain := []byte(`{"message":"resign"}`)
	h, body := mustSignHeaderEnvelope(t, "POST", "/v1/echo", "", plain, keys)

	// 未知 key_id（重签后到达选钥环节）
	h.Set(HeaderKeyID, "unknown")
	resignHeaderEnvelope(t, keys.Decrypt, "POST", "/v1/echo", "", h, body)
	if _, _, err := OpenHeaderEnvelope("POST", "/v1/echo", "", body, h, testRing, 300*time.Second); err == nil {
		t.Fatal("未知 key_id 应校验失败")
	}

	// 防借壳：key_algorithm 与密钥条目配对不一致（重签后到达配对环节）
	h2, body2 := mustSignHeaderEnvelope(t, "POST", "/v1/echo", "", plain, keys)
	h2.Set(HeaderKeyAlgorithm, "sm2")
	resignHeaderEnvelope(t, keys.Decrypt, "POST", "/v1/echo", "", h2, body2)
	_, _, err := OpenHeaderEnvelope("POST", "/v1/echo", "", body2, h2, testRing, 300*time.Second)
	if err == nil {
		t.Fatal("算法配对不一致应拒绝")
	}
	if !strings.Contains(err.Error(), "算法配对不匹配") {
		t.Fatalf("err = %v, want 算法配对不匹配", err)
	}

	// 未实现的对称算法（重签后到达算法环节）
	h3, body3 := mustSignHeaderEnvelope(t, "POST", "/v1/echo", "", plain, keys)
	h3.Set(HeaderAlgorithm, "des-cbc")
	resignHeaderEnvelope(t, keys.Decrypt, "POST", "/v1/echo", "", h3, body3)
	if _, _, err := OpenHeaderEnvelope("POST", "/v1/echo", "", body3, h3, testRing, 300*time.Second); err == nil {
		t.Fatal("不支持的内容算法应拒绝")
	}
}

func TestOpenHeaderEnvelopeExpiredTimestamp(t *testing.T) {
	keys := newTestKeys(t)
	h, body := mustSignHeaderEnvelope(t, "POST", "/v1/echo", "", []byte(`{}`), keys)
	h.Set(HeaderTimestamp, "1760000000")
	resignHeaderEnvelope(t, keys.Decrypt, "POST", "/v1/echo", "", h, body)
	if _, _, err := OpenHeaderEnvelope("POST", "/v1/echo", "", body, h, testRing, 300*time.Second); err == nil {
		t.Fatal("时间戳超窗应校验失败")
	}
	// 非十进制时间戳同样拒绝
	h2, body2 := mustSignHeaderEnvelope(t, "POST", "/v1/echo", "", []byte(`{}`), keys)
	h2.Set(HeaderTimestamp, "not-a-number")
	resignHeaderEnvelope(t, keys.Decrypt, "POST", "/v1/echo", "", h2, body2)
	if _, _, err := OpenHeaderEnvelope("POST", "/v1/echo", "", body2, h2, testRing, 300*time.Second); err == nil {
		t.Fatal("时间戳非法应校验失败")
	}
}

// TestOpenHeaderEnvelopeMissingHeaders 半缺拒绝：缺任一必需项按非法信封拒绝；
// 全部缺失时 OpenHeaderEnvelope 同样拒绝（信封/明文路由由 HasEnvelopeHeader 判定）。
func TestOpenHeaderEnvelopeMissingHeaders(t *testing.T) {
	keys := newTestKeys(t)
	h, body := mustSignHeaderEnvelope(t, "POST", "/v1/echo", "", []byte(`{}`), keys)
	required := []string{
		HeaderKeyID, HeaderKeyAlgorithm, HeaderAlgorithm,
		HeaderKeyCipher, HeaderTimestamp, HeaderSignature, HeaderIV,
	}
	for _, name := range required {
		missing := h.Clone()
		missing.Del(name)
		if _, _, err := OpenHeaderEnvelope("POST", "/v1/echo", "", body, missing, testRing, 300*time.Second); err == nil {
			t.Fatalf("缺少 %s 应拒绝", name)
		}
	}
	// 全缺（明文请求误入信封管道）
	if _, _, err := OpenHeaderEnvelope("POST", "/v1/echo", "", body, http.Header{}, testRing, 300*time.Second); err == nil {
		t.Fatal("全部缺失应拒绝")
	}
	// GET 携带非空 iv：拒绝（避免服务端忽略/采用的歧义）
	gh, _ := mustSignHeaderEnvelope(t, "GET", "/v1/ping", "", nil, keys)
	gh.Set(HeaderIV, base64.StdEncoding.EncodeToString(make([]byte, IVSize)))
	resignHeaderEnvelope(t, keys.Decrypt, "GET", "/v1/ping", "", gh, nil)
	if _, _, err := OpenHeaderEnvelope("GET", "/v1/ping", "", nil, gh, testRing, 300*time.Second); err == nil {
		t.Fatal("GET 携带非空 iv 应拒绝")
	}
}

func TestOpenHeaderEnvelopeRotation(t *testing.T) {
	// 轮换场景：旧密钥客户端用旧公钥 + 旧 key_id 的 header 信封仍可全链路
	newPriv, err := GenerateRSAKey(2048)
	if err != nil {
		t.Fatalf("生成新主密钥失败: %v", err)
	}
	ring, err := NewKeyRing("k2026", map[string]*KeyItem{
		"k2026":   {Algorithm: AlgorithmRSAOAEP, Priv: newPriv},
		testKeyID: {Algorithm: AlgorithmRSAOAEP, Priv: testPriv},
	})
	if err != nil {
		t.Fatalf("构造轮换密钥环失败: %v", err)
	}
	keys := newTestKeys(t)
	h, body, err := SignHeaderEnvelope("POST", "/v1/echo", "", []byte(`{"name":"rotation"}`), keys, &testPriv.PublicKey, testKeyID)
	if err != nil {
		t.Fatalf("构造信封失败: %v", err)
	}
	plain, gotKeys, err := OpenHeaderEnvelope("POST", "/v1/echo", "", body, h, ring, 300*time.Second)
	if err != nil {
		t.Fatalf("旧密钥解密失败: %v", err)
	}
	if string(plain) != `{"name":"rotation"}` {
		t.Fatalf("旧密钥解密明文不匹配: got %s", plain)
	}
	if !bytes.Equal(gotKeys.Decrypt, keys.Decrypt) {
		t.Fatal("旧密钥对解出的密钥不一致")
	}
}

func TestSignHeaderEnvelopeGuards(t *testing.T) {
	keys := newTestKeys(t)
	// 空 key_id
	if _, _, err := SignHeaderEnvelope("GET", "/v1/ping", "", nil, keys, &testPriv.PublicKey, ""); err == nil {
		t.Fatal("空 key_id 应报错")
	}
	// 未实现的对称算法经由 none/aes 之外的入口不可达，这里校验 build 的守卫
	if _, _, err := buildHeaderEnvelope("GET", "/v1/ping", "", nil, keys, &testPriv.PublicKey, testKeyID, "sm4-gcm"); err == nil {
		t.Fatal("未实现的对称算法应报错")
	}
	// GET 请求携带非空 payload：客户端误用直接报错
	if _, _, err := SignHeaderEnvelope("GET", "/v1/ping", "", []byte("data"), keys, &testPriv.PublicKey, testKeyID); err == nil {
		t.Fatal("GET 信封 payload 必须为空")
	}
	// 密钥长度非法
	bad := &KeyPair{Decrypt: make([]byte, 16), Encrypt: make([]byte, 32)}
	if _, _, err := SignHeaderEnvelope("GET", "/v1/ping", "", nil, bad, &testPriv.PublicKey, testKeyID); err == nil {
		t.Fatal("密钥长度非法应报错")
	}
}

// TestHeaderEnvelopeIndependentKeys 签名密钥与分发密钥解耦：用 kA 签名但
// key_cipher 内是 kB，验签应以 key_cipher 解出的 kD 复核（防签名密钥漂移）。
func TestHeaderEnvelopeIndependentKeys(t *testing.T) {
	signer := newTestKeys(t)
	h, body, err := SignHeaderEnvelope("POST", "/v1/echo", "", []byte(`{}`), signer, &testPriv.PublicKey, testKeyID)
	if err != nil {
		t.Fatalf("构造信封失败: %v", err)
	}
	// 以签名串直接按 signer 密钥重签后，服务端用 key_cipher 解出的密钥验签
	// ——本协议两者恒一致（kD 既签名又解密），此处验证签名字段确实绑定
	// key_cipher 解出的密钥：篡改 key_cipher 会使验签失败
	other := newTestKeys(t)
	kc, err := EncryptKeys(&testPriv.PublicKey, other)
	if err != nil {
		t.Fatalf("加密密钥失败: %v", err)
	}
	h.Set(HeaderKeyCipher, kc)
	if _, _, err := OpenHeaderEnvelope("POST", "/v1/echo", "", body, h, testRing, 300*time.Second); err == nil {
		t.Fatal("key_cipher 与签名密钥不一致应验签失败")
	}
}
