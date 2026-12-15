package crypto

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"strings"
	"testing"
	"time"
)

// 测试 RSA 密钥与密钥环：TestMain 中一次生成，各用例复用。
var (
	testPriv   *rsa.PrivateKey
	testPubPEM []byte
	testRing   *KeyRing
)

// testKeyID 密钥环主密钥 ID。
const testKeyID = "test"

func TestMain(m *testing.M) {
	priv, err := GenerateRSAKey(2048)
	if err != nil {
		panic(err)
	}
	testPriv = priv
	testPubPEM, err = MarshalPublicKeyPEM(&priv.PublicKey)
	if err != nil {
		panic(err)
	}
	testRing, err = NewKeyRing(testKeyID, map[string]*KeyItem{
		testKeyID: {Algorithm: AlgorithmRSAOAEP, Priv: testPriv},
	})
	if err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}

// x509MarshalPKCS8 导出 PEM（PKCS#8）私钥。
func x509MarshalPKCS8(priv *rsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// x509MarshalPKCS1 导出 PEM（PKCS#1）私钥。
func x509MarshalPKCS1(priv *rsa.PrivateKey) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})
}

// newTestKeys 生成测试用对称密钥对。
func newTestKeys(t *testing.T) *KeyPair {
	t.Helper()
	keys, err := NewKeyPair()
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}
	return keys
}

// mustEnvelope 构造请求信封（默认主密钥 + 默认非对称算法）并序列化为报文。
func mustEnvelope(t *testing.T, plain []byte, keys *KeyPair) (*Envelope, []byte) {
	t.Helper()
	return mustEnvelopeWithID(t, plain, keys, &testPriv.PublicKey, testKeyID)
}

// mustEnvelopeWithID 构造请求信封，指定公钥与密钥 ID（轮换场景）。
func mustEnvelopeWithID(t *testing.T, plain []byte, keys *KeyPair, pub *rsa.PublicKey, keyID string) (*Envelope, []byte) {
	t.Helper()
	env, err := NewRequestEnvelope(plain, keys, pub, keyID, AlgorithmRSAOAEP, AlgorithmAESGCM)
	if err != nil {
		t.Fatalf("构造信封失败: %v", err)
	}
	data, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("信封序列化失败: %v", err)
	}
	return env, data
}

func TestRequestResponseRoundtrip(t *testing.T) {
	keys := newTestKeys(t)
	plain := []byte(`{"name":"ping","value":1}`)
	env, data := mustEnvelope(t, plain, keys)

	if env.KeyID != testKeyID || env.KeyAlgorithm != AlgorithmRSAOAEP {
		t.Fatalf("信封密钥选路字段缺失: key_id=%q key_algorithm=%q", env.KeyID, env.KeyAlgorithm)
	}
	if !IsEnvelope(data) {
		t.Fatal("信封报文未被识别")
	}
	var parsed Envelope
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("信封反序列化失败: %v", err)
	}
	gotPlain, gotKeys, err := OpenRequestEnvelope(&parsed, testRing, 300*time.Second)
	if err != nil {
		t.Fatalf("解请求信封失败: %v", err)
	}
	if !bytes.Equal(gotPlain, plain) {
		t.Fatalf("请求明文不匹配: got %s", gotPlain)
	}
	if !bytes.Equal(gotKeys.Decrypt, keys.Decrypt) || !bytes.Equal(gotKeys.Encrypt, keys.Encrypt) {
		t.Fatal("解出的密钥与原始密钥不一致")
	}

	// 响应方向：kE 加密，客户端用同一密钥对解开
	reply := []byte(`{"message":"pong"}`)
	respEnv, err := SealResponseEnvelope(reply, gotKeys)
	if err != nil {
		t.Fatalf("构造响应信封失败: %v", err)
	}
	if respEnv.KeyCipher != "" || respEnv.KeyID != "" || respEnv.KeyAlgorithm != "" {
		t.Fatal("响应信封不应携带密钥分发字段")
	}
	gotReply, err := OpenResponseEnvelope(respEnv, gotKeys, 300*time.Second)
	if err != nil {
		t.Fatalf("解响应信封失败: %v", err)
	}
	if !bytes.Equal(gotReply, reply) {
		t.Fatalf("响应明文不匹配: got %s", gotReply)
	}
}

func TestIsEnvelope(t *testing.T) {
	keys := newTestKeys(t)
	_, data := mustEnvelope(t, []byte(`{"a":1}`), keys)
	if !IsEnvelope(data) {
		t.Fatal("信封报文未被识别")
	}
	if IsEnvelope([]byte(`{"name":"x"}`)) {
		t.Fatal("普通业务 JSON 不应被识别为信封")
	}
	if IsEnvelope([]byte(`[]`)) || IsEnvelope(nil) || IsEnvelope([]byte("")) {
		t.Fatal("非对象报文不应被识别为信封")
	}
}

func TestOpenRequestExpiredTimestamp(t *testing.T) {
	keys := newTestKeys(t)
	env, _ := mustEnvelope(t, []byte(`{}`), keys)
	env.Timestamp = time.Now().Add(-301 * time.Second).Unix()
	if _, _, err := OpenRequestEnvelope(env, testRing, 300*time.Second); err == nil {
		t.Fatal("时间戳超窗应校验失败")
	}
}

func TestOpenRequestBadSignature(t *testing.T) {
	keys := newTestKeys(t)
	env, _ := mustEnvelope(t, []byte(`{}`), keys)
	env.Signature = strings.Repeat("A", len(env.Signature))
	if _, _, err := OpenRequestEnvelope(env, testRing, 300*time.Second); err == nil {
		t.Fatal("签名篡改应校验失败")
	}
}

// TestOpenRequestTamperKeyID 篡改密钥 ID（伪造签名按篡改后字段重算）应被
// "未知密钥 ID" 拦截——选路字段虽被签名覆盖，篡改到合法 ID 也只会选到
// 轮换期合法私钥，不存在绕过面。
func TestOpenRequestTamperKeyID(t *testing.T) {
	keys := newTestKeys(t)
	env, _ := mustEnvelope(t, []byte(`{}`), keys)
	env.KeyID = "unknown"
	env.Signature = signRequest(keys.Decrypt, env.Algorithm, env.KeyAlgorithm, env.KeyID, env.IV, env.Timestamp, env.CipherText)
	if _, _, err := OpenRequestEnvelope(env, testRing, 300*time.Second); err == nil {
		t.Fatal("未知密钥 ID 应校验失败")
	}
}

func TestOpenRequestBadCiphertext(t *testing.T) {
	keys := newTestKeys(t)
	env, _ := mustEnvelope(t, []byte(`{}`), keys)
	// 篡改密文：签名同步伪造（绕过验签）后仍应被 GCM 认证标签拦截
	env.CipherText = base64.StdEncoding.EncodeToString([]byte("tampered"))
	env.Signature = signRequest(keys.Decrypt, env.Algorithm, env.KeyAlgorithm, env.KeyID, env.IV, env.Timestamp, env.CipherText)
	if _, _, err := OpenRequestEnvelope(env, testRing, 300*time.Second); err == nil {
		t.Fatal("密文篡改应解密失败")
	}
}

func TestOpenRequestUnsupportedAlgorithm(t *testing.T) {
	keys := newTestKeys(t)
	env, _ := mustEnvelope(t, []byte(`{}`), keys)
	env.Algorithm = "des-cbc"
	if _, _, err := OpenRequestEnvelope(env, testRing, 300*time.Second); err == nil {
		t.Fatal("不支持的算法应报错")
	}
}

func TestOpenRequestBadKeyCipher(t *testing.T) {
	keys := newTestKeys(t)
	env, _ := mustEnvelope(t, []byte(`{}`), keys)
	env.KeyCipher = "not-base64!!!"
	if _, _, err := OpenRequestEnvelope(env, testRing, 300*time.Second); err == nil {
		t.Fatal("key_cipher 非 base64 应报错")
	}

	env2, _ := mustEnvelope(t, []byte(`{}`), keys)
	// 用私钥不匹配的密钥环解密（密钥不匹配场景）
	other, err := GenerateRSAKey(2048)
	if err != nil {
		t.Fatalf("生成 RSA 失败: %v", err)
	}
	otherRing, err := NewKeyRing("other", map[string]*KeyItem{
		"other": {Algorithm: AlgorithmRSAOAEP, Priv: other},
	})
	if err != nil {
		t.Fatalf("构造密钥环失败: %v", err)
	}
	if _, _, err := OpenRequestEnvelope(env2, otherRing, 300*time.Second); err == nil {
		t.Fatal("私钥不匹配应解密失败")
	}
}

func TestKeyRing(t *testing.T) {
	if _, err := NewKeyRing("", map[string]*KeyItem{testKeyID: {Algorithm: AlgorithmRSAOAEP, Priv: testPriv}}); err == nil {
		t.Fatal("主密钥 ID 为空应报错")
	}
	if _, err := NewKeyRing("missing", map[string]*KeyItem{testKeyID: {Algorithm: AlgorithmRSAOAEP, Priv: testPriv}}); err == nil {
		t.Fatal("主密钥不在环内应报错")
	}
	if _, err := NewKeyRing(testKeyID, nil); err == nil {
		t.Fatal("空密钥环应报错")
	}
	if testRing.Get("unknown") != nil {
		t.Fatal("未知密钥 ID 应返回 nil")
	}
	if testRing.Get("") != nil {
		t.Fatal("空密钥 ID 应返回 nil")
	}
	if item := testRing.Get(testKeyID); item == nil || item.Priv != testPriv || item.Algorithm != AlgorithmRSAOAEP {
		t.Fatal("主密钥条目读取不正确")
	}
	if testRing.Primary() != testKeyID {
		t.Fatal("主密钥 ID 不正确")
	}
	var nilRing *KeyRing
	if nilRing.Len() != 0 || nilRing.Get(testKeyID) != nil || nilRing.Primary() != "" {
		t.Fatal("nil 密钥环应安全返回零值")
	}
}

// TestOpenRequestAlgorithmMismatch 信封 key_algorithm 与密钥条目配对算法
// 不一致应拒绝（防借壳：用某密钥 ID 却声明其他算法绕过白名单门控）。
func TestOpenRequestAlgorithmMismatch(t *testing.T) {
	keys := newTestKeys(t)
	env, err := NewRequestEnvelope([]byte(`{}`), keys, &testPriv.PublicKey, testKeyID, "sm2", AlgorithmAESGCM)
	if err != nil {
		t.Fatalf("构造信封失败: %v", err)
	}
	_, _, err = OpenRequestEnvelope(env, testRing, 300*time.Second)
	if err == nil {
		t.Fatal("算法配对不一致应拒绝")
	}
	if !strings.Contains(err.Error(), "算法配对不匹配") {
		t.Fatalf("err = %v, want 算法配对不匹配", err)
	}
}

// TestNewRequestEnvelopeUnsupportedSymmetric 未实现的对称算法在客户端构造
// 信封时即报错（当前仅实现 aes-256-gcm）。
func TestNewRequestEnvelopeUnsupportedSymmetric(t *testing.T) {
	keys := newTestKeys(t)
	if _, err := NewRequestEnvelope([]byte(`{}`), keys, &testPriv.PublicKey, testKeyID, AlgorithmRSAOAEP, "sm4-gcm"); err == nil {
		t.Fatal("未实现的对称算法应报错")
	}
}

func TestOpenRequestRotation(t *testing.T) {
	// 轮换场景：新增主密钥 k2026，旧密钥 test 保留仅解密；
	// 旧客户端仍用旧公钥 + 旧 key_id 加密，服务端按 key_id 选旧私钥解出。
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
	if ring.Primary() != "k2026" {
		t.Fatalf("主密钥 = %q, want k2026", ring.Primary())
	}

	plain := []byte(`{"name":"rotation"}`)
	keys := newTestKeys(t)
	env, _ := mustEnvelopeWithID(t, plain, keys, &testPriv.PublicKey, testKeyID)
	gotPlain, gotKeys, err := OpenRequestEnvelope(env, ring, 300*time.Second)
	if err != nil {
		t.Fatalf("旧密钥解密失败: %v", err)
	}
	if !bytes.Equal(gotPlain, plain) {
		t.Fatalf("旧密钥解密明文不匹配: got %s", gotPlain)
	}

	// 主密钥路径同样可解
	keys2 := newTestKeys(t)
	env2, _ := mustEnvelopeWithID(t, plain, keys2, &newPriv.PublicKey, "k2026")
	if _, _, err := OpenRequestEnvelope(env2, ring, 300*time.Second); err != nil {
		t.Fatalf("主密钥解密失败: %v", err)
	}
	if !bytes.Equal(gotKeys.Decrypt, keys.Decrypt) {
		t.Fatal("旧密钥对解出的密钥不一致")
	}
}

func TestVerifyTimestamp(t *testing.T) {
	if !VerifyTimestamp(time.Now().Unix(), 300*time.Second) {
		t.Fatal("当前时间戳应在窗口内")
	}
	if VerifyTimestamp(time.Now().Add(-5*time.Minute).Unix(), 300*time.Second) {
		t.Fatal("超窗时间戳应返回 false")
	}
	// 未来时间（时钟偏差）同样受窗口约束
	if VerifyTimestamp(time.Now().Add(10*time.Minute).Unix(), 300*time.Second) {
		t.Fatal("未来超窗时间戳应返回 false")
	}
}

func TestEncryptDecrypt(t *testing.T) {
	keys := newTestKeys(t)
	iv, err := NewIV()
	if err != nil {
		t.Fatalf("生成 iv 失败: %v", err)
	}
	plain := []byte("hello world")
	ct, err := Encrypt(plain, keys.Decrypt, iv)
	if err != nil {
		t.Fatalf("加密失败: %v", err)
	}
	got, err := Decrypt(ct, keys.Decrypt, iv)
	if err != nil {
		t.Fatalf("解密失败: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("明文不匹配: got %s", got)
	}
	// 长度非法的密钥应报错
	if _, err := Encrypt(plain, make([]byte, 16), iv); err == nil {
		t.Fatal("16 字节密钥应报错")
	}
	if _, err := Encrypt(plain, keys.Decrypt, make([]byte, 8)); err == nil {
		t.Fatal("8 字节 iv 应报错")
	}
}

func TestLoadPrivateKey(t *testing.T) {
	// PKCS#8 导出
	p8, err := x509MarshalPKCS8(testPriv)
	if err != nil {
		t.Fatalf("PKCS#8 序列化失败: %v", err)
	}
	if _, err := LoadPrivateKey(p8); err != nil {
		t.Fatalf("PKCS#8 私钥解析失败: %v", err)
	}
	// PKCS#1 导出
	p1 := x509MarshalPKCS1(testPriv)
	if _, err := LoadPrivateKey(p1); err != nil {
		t.Fatalf("PKCS#1 私钥解析失败: %v", err)
	}
	if _, err := LoadPrivateKey([]byte("not pem")); err == nil {
		t.Fatal("非 PEM 内容应报错")
	}
	if len(testPubPEM) == 0 {
		t.Fatal("公钥 PEM 导出为空")
	}
}
