package middleware

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	kerrors "github.com/go-kratos/kratos/v3/errors"
	"github.com/go-kratos/kratos/v3/transport"
	pbjson "google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/durationpb"

	pingv1 "kratos_template/api/ping/v1"
	"kratos_template/internal/conf"
	"kratos_template/pkg/crypto"
)

// writeTestPrivateKey 生成 RSA 私钥写入临时 PEM 文件，返回路径。
func writeTestPrivateKey(t *testing.T) string {
	t.Helper()
	return writeTestPrivateKeyFile(t, mustTestRSA(t))
}

// writeTestPrivateKeyFile 将私钥写入临时 PEM 文件，返回路径。
func writeTestPrivateKeyFile(t *testing.T, priv *rsa.PrivateKey) string {
	t.Helper()
	der := x509.MarshalPKCS1PrivateKey(priv)
	path := filepath.Join(t.TempDir(), "private_"+time.Now().Format("150405.000000000")+".pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatalf("写入私钥文件失败: %v", err)
	}
	return path
}

// mustTestRSA 生成测试 RSA 密钥。
func mustTestRSA(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	priv, err := crypto.GenerateRSAKey(2048)
	if err != nil {
		t.Fatalf("生成 RSA 失败: %v", err)
	}
	return priv
}

// newTestProtocol 构造单链路协议配置（enabled + 可选密钥路径 + 算法白名单）。
func newTestProtocol(enabled bool, keyPath string, algorithms, asymmetric []string) *conf.Server_Crypto_Protocol {
	p := &conf.Server_Crypto_Protocol{
		Enabled:              enabled,
		ReplayWindow:         durationpb.New(300 * time.Second),
		Algorithms:           algorithms,
		AsymmetricAlgorithms: asymmetric,
	}
	if keyPath != "" {
		p.Keys = []*conf.Server_Crypto_Key{{Id: "test", Path: keyPath}}
	}
	return p
}

// newTestCrypto 构造 HTTP 链路启用的 Crypto（gRPC 关闭；跳过 config.Manager 订阅）。
func newTestCrypto(t *testing.T, enabled bool, keyPath string) *Crypto {
	t.Helper()
	return newTestCryptoCfg(t, &conf.Server_Crypto{
		Http: newTestProtocol(enabled, keyPath, nil, nil),
	})
}

// newTestCryptoGRPC 构造 gRPC 链路启用的 Crypto（HTTP 关闭）。
func newTestCryptoGRPC(t *testing.T, enabled bool, keyPath string) *Crypto {
	t.Helper()
	return newTestCryptoCfg(t, &conf.Server_Crypto{
		Grpc: newTestProtocol(enabled, keyPath, nil, nil),
	})
}

// newTestCryptoCfg 按完整配置构造 Crypto（跳过 config.Manager 订阅）。
func newTestCryptoCfg(t *testing.T, cfg *conf.Server_Crypto) *Crypto {
	t.Helper()
	c := &Crypto{}
	c.apply(cfg)
	return c
}

// cryptoPrimaryKey 返回指定链路当前主密钥（ID + 解析后的公钥）。
func cryptoPrimaryKey(t *testing.T, c *Crypto, protocol string) (string, *rsa.PublicKey) {
	t.Helper()
	for _, k := range c.PublicKeys(protocol) {
		if k.Primary {
			return k.KeyID, parsePEMPublicKey(t, k.PEM)
		}
	}
	t.Fatalf("链路 %s 密钥环无主密钥", protocol)
	return "", nil
}

// parsePEMPublicKey 解析 PEM（PKIX）公钥。
func parsePEMPublicKey(t *testing.T, pemStr string) *rsa.PublicKey {
	t.Helper()
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		t.Fatal("公钥 PEM 非法")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatalf("公钥解析失败: %v", err)
	}
	return pub.(*rsa.PublicKey)
}

// envelopeRequest 构造携带 header 信封的 HTTP POST 请求（HTTP 主密钥加密，
// body 为密文二进制），返回请求、客户端密钥对与所用密钥 ID。
func envelopeRequest(t *testing.T, c *Crypto, plain []byte) (*http.Request, *crypto.KeyPair, string) {
	t.Helper()
	keyID, pub := cryptoPrimaryKey(t, c, ProtocolHTTP)
	return envelopeRequestWithID(t, c, plain, pub, keyID)
}

// envelopeRequestWithID 构造携带 header 信封的 HTTP POST 请求，指定公钥与密钥 ID。
func envelopeRequestWithID(t *testing.T, c *Crypto, plain []byte, pub *rsa.PublicKey, keyID string) (*http.Request, *crypto.KeyPair, string) {
	t.Helper()
	keys := mustClientKeys(t)
	header, body, err := crypto.SignHeaderEnvelope(http.MethodPost, "/v1/echo", "", plain, keys, pub, keyID)
	if err != nil {
		t.Fatalf("构造信封失败: %v", err)
	}
	r := httptest.NewRequest(http.MethodPost, "/v1/echo", bytes.NewReader(body))
	setEnvelopeHeaders(r, header)
	r.Header.Set("Content-Type", "application/json")
	return r, keys, keyID
}

// envelopeGetRequest 构造携带 header 信封的 HTTP GET 请求（无 body、不发 iv）。
func envelopeGetRequest(t *testing.T, c *Crypto, path, rawQuery string) (*http.Request, *crypto.KeyPair, string) {
	t.Helper()
	keyID, pub := cryptoPrimaryKey(t, c, ProtocolHTTP)
	keys, err := crypto.NewKeyPair()
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}
	header, body, err := crypto.SignHeaderEnvelope(http.MethodGet, path, rawQuery, nil, keys, pub, keyID)
	if err != nil {
		t.Fatalf("构造 GET 信封失败: %v", err)
	}
	u := path
	if rawQuery != "" {
		u += "?" + rawQuery
	}
	r := httptest.NewRequest(http.MethodGet, u, bytes.NewReader(body))
	setEnvelopeHeaders(r, header)
	return r, keys, keyID
}

// plainSignedRequest 构造携带 none 明文签名信封的 HTTP 请求（body 即明文原样），
// 返回请求与客户端密钥对。
func plainSignedRequest(t *testing.T, c *Crypto, method, path string, plain []byte) (*http.Request, *crypto.KeyPair) {
	t.Helper()
	keyID, pub := cryptoPrimaryKey(t, c, ProtocolHTTP)
	keys := mustClientKeys(t)
	header, body, err := crypto.SignPlainHeaderEnvelope(method, path, "", plain, keys, pub, keyID)
	if err != nil {
		t.Fatalf("构造明文签名信封失败: %v", err)
	}
	r := httptest.NewRequest(method, path, bytes.NewReader(body))
	setEnvelopeHeaders(r, header)
	r.Header.Set("Content-Type", "application/json")
	return r, keys
}

// mustClientKeys 生成客户端密钥对。
func mustClientKeys(t *testing.T) *crypto.KeyPair {
	t.Helper()
	keys, err := crypto.NewKeyPair()
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}
	return keys
}

// setEnvelopeHeaders 将信封 header 逐项写入请求。
func setEnvelopeHeaders(r *http.Request, header http.Header) {
	for k, vs := range header {
		for _, v := range vs {
			r.Header.Set(k, v)
		}
	}
}

func TestRequestDecoderResponseEncoderFlow(t *testing.T) {
	c := newTestCrypto(t, true, writeTestPrivateKey(t))
	plain := []byte(`{"message":"hello"}`)
	r, keys, _ := envelopeRequest(t, c, plain)

	var in pingv1.PingReply
	if err := c.RequestDecoder()(r, &in); err != nil {
		t.Fatalf("信封解码失败: %v", err)
	}
	if in.GetMessage() != "hello" {
		t.Fatalf("明文字段不匹配: got %q", in.GetMessage())
	}

	reply := &pingv1.PingReply{Message: "pong"}
	rec := httptest.NewRecorder()
	if err := c.ResponseEncoder()(rec, r, reply); err != nil {
		t.Fatalf("响应编码失败: %v", err)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", got)
	}
	var env crypto.Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("响应信封反序列化失败: %v", err)
	}
	data, err := crypto.OpenResponseEnvelope(&env, keys, 300*time.Second)
	if err != nil {
		t.Fatalf("响应信封解密失败: %v", err)
	}
	var out pingv1.PingReply
	if err := pbjson.Unmarshal(data, &out); err != nil {
		t.Fatalf("响应明文反序列化失败: %v", err)
	}
	if out.GetMessage() != "pong" {
		t.Fatalf("响应明文不匹配: got %q", out.GetMessage())
	}

	// 密钥应被响应编码器读取后清理
	if keys2 := c.takeKeys(r); keys2 != nil {
		t.Fatal("密钥应被消费清理")
	}
}

func TestErrorEncoderFlow(t *testing.T) {
	c := newTestCrypto(t, true, writeTestPrivateKey(t))
	plain := []byte(`{"message":"boom"}`)
	r, keys, _ := envelopeRequest(t, c, plain)
	var in pingv1.PingReply
	if err := c.RequestDecoder()(r, &in); err != nil {
		t.Fatalf("信封解码失败: %v", err)
	}

	rec := httptest.NewRecorder()
	c.ErrorEncoder()(rec, r, kerrors.BadRequest("TEST_REASON", "boom"))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
	var env crypto.Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("错误信封反序列化失败: %v", err)
	}
	data, err := crypto.OpenResponseEnvelope(&env, keys, 300*time.Second)
	if err != nil {
		t.Fatalf("错误信封解密失败: %v", err)
	}
	if !bytes.Contains(data, []byte("TEST_REASON")) {
		t.Fatalf("错误明文缺少 reason: %s", data)
	}
}

func TestPlainRequestPassthrough(t *testing.T) {
	c := newTestCrypto(t, true, writeTestPrivateKey(t))
	r := httptest.NewRequest(http.MethodPost, "/v1/echo", bytes.NewReader([]byte(`{"message":"plain"}`)))
	r.Header.Set("Content-Type", "application/json")

	var in pingv1.PingReply
	if err := c.RequestDecoder()(r, &in); err != nil {
		t.Fatalf("明文解码失败: %v", err)
	}
	if in.GetMessage() != "plain" {
		t.Fatalf("明文字段不匹配: got %q", in.GetMessage())
	}
	if c.takeKeys(r) != nil {
		t.Fatal("明文请求不应产生密钥")
	}

	// 明文请求 → 明文响应（无信封）
	rec := httptest.NewRecorder()
	if err := c.ResponseEncoder()(rec, r, &pingv1.PingReply{Message: "plain-pong"}); err != nil {
		t.Fatalf("明文响应编码失败: %v", err)
	}
	if crypto.IsEnvelope(rec.Body.Bytes()) {
		t.Fatal("明文请求的响应不应被加密")
	}
	if !bytes.Contains(rec.Body.Bytes(), []byte("plain-pong")) {
		t.Fatalf("明文响应内容不匹配: %s", rec.Body.String())
	}
}

func TestDisabledPassthrough(t *testing.T) {
	c := newTestCrypto(t, false, writeTestPrivateKey(t))
	r := httptest.NewRequest(http.MethodPost, "/v1/echo", bytes.NewReader([]byte(`{"message":"plain"}`)))
	r.Header.Set("Content-Type", "application/json")

	var in pingv1.PingReply
	if err := c.RequestDecoder()(r, &in); err != nil {
		t.Fatalf("关闭状态下明文解码失败: %v", err)
	}
	if c.takeKeys(r) != nil {
		t.Fatal("关闭状态不应产生密钥")
	}
}

func TestGRPCCodecRoundtrip(t *testing.T) {
	c := newTestCryptoGRPC(t, true, writeTestPrivateKey(t))
	codec := grpcCodec{c: c}
	keys, err := crypto.NewKeyPair()
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}
	keyID, pub := cryptoPrimaryKey(t, c, ProtocolGRPC)
	env, err := crypto.NewRequestEnvelope([]byte(`{"message":"grpc-in"}`), keys, pub, keyID, crypto.AlgorithmRSAOAEP, crypto.AlgorithmAESGCM)
	if err != nil {
		t.Fatalf("构造信封失败: %v", err)
	}
	data, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("信封序列化失败: %v", err)
	}

	in := &pingv1.PingReply{}
	if err := codec.Unmarshal(data, in); err != nil {
		t.Fatalf("gRPC 信封解码失败: %v", err)
	}
	if in.GetMessage() != "grpc-in" {
		t.Fatalf("明文字段不匹配: got %q", in.GetMessage())
	}

	// 中间件将密钥从请求指针转移到响应指针
	handler := func(ctx context.Context, req any) (any, error) {
		return &pingv1.PingReply{Message: "grpc-out"}, nil
	}
	reply, err := c.Middleware()(handler)(context.Background(), in)
	if err != nil {
		t.Fatalf("中间件执行失败: %v", err)
	}
	out, err := codec.Marshal(reply)
	if err != nil {
		t.Fatalf("gRPC 响应编码失败: %v", err)
	}
	var respEnv crypto.Envelope
	if err := json.Unmarshal(out, &respEnv); err != nil {
		t.Fatalf("响应信封反序列化失败: %v", err)
	}
	plain, err := crypto.OpenResponseEnvelope(&respEnv, keys, 300*time.Second)
	if err != nil {
		t.Fatalf("响应信封解密失败: %v", err)
	}
	var outMsg pingv1.PingReply
	if err := pbjson.Unmarshal(plain, &outMsg); err != nil {
		t.Fatalf("响应明文反序列化失败: %v", err)
	}
	if outMsg.GetMessage() != "grpc-out" {
		t.Fatalf("响应明文不匹配: got %q", outMsg.GetMessage())
	}
	// 密钥应被 Marshal 消费清理
	if c.takeKeys(reply) != nil {
		t.Fatal("响应密钥应被 Marshal 消费清理")
	}
}

func TestGRPCCodecPlainPassthrough(t *testing.T) {
	c := newTestCryptoGRPC(t, true, writeTestPrivateKey(t))
	codec := grpcCodec{c: c}

	in := &pingv1.PingReply{}
	if err := codec.Unmarshal([]byte(`{"message":"plain"}`), in); err != nil {
		t.Fatalf("明文解码失败: %v", err)
	}
	if c.takeKeys(in) != nil {
		t.Fatal("明文请求不应产生密钥")
	}

	out, err := codec.Marshal(&pingv1.PingReply{Message: "plain-pong"})
	if err != nil {
		t.Fatalf("明文编码失败: %v", err)
	}
	if crypto.IsEnvelope(out) {
		t.Fatal("无密钥响应不应被加密")
	}
}

func TestReplayWindowDefault(t *testing.T) {
	c := newTestCrypto(t, true, writeTestPrivateKey(t))
	if s := c.httpState.Load(); s.window != 300*time.Second {
		t.Errorf("默认窗口 = %v, want 300s", s.window)
	}
}

func TestKeyRingFallbackOnLoadFailure(t *testing.T) {
	// 配置路径不存在时该条目跳过，全部加载失败回退兜底临时密钥，组件保持可用
	c := newTestCryptoCfg(t, &conf.Server_Crypto{
		Http: newTestProtocol(true, filepath.Join(t.TempDir(), "missing.pem"), nil, nil),
	})
	if !c.httpState.Load().usable() {
		t.Fatal("私钥全部加载失败应回退兜底密钥")
	}
	keys := c.PublicKeys(ProtocolHTTP)
	if len(keys) != 1 || keys[0].KeyID != ephemeralKeyID || !keys[0].Primary {
		t.Fatalf("兜底密钥信息不正确: %+v", keys)
	}
}

func TestPemInlineKey(t *testing.T) {
	// pem 内联密钥值（path 为空）可直接加载
	priv := mustTestRSA(t)
	pemStr := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)}))
	c := newTestCryptoCfg(t, &conf.Server_Crypto{
		Http: &conf.Server_Crypto_Protocol{
			Enabled:      true,
			ReplayWindow: durationpb.New(300 * time.Second),
			Keys:         []*conf.Server_Crypto_Key{{Id: "inline", Pem: pemStr}},
		},
	})
	if !c.httpState.Load().usable() {
		t.Fatal("pem 内联密钥应加载成功")
	}
	keyID, pub := cryptoPrimaryKey(t, c, ProtocolHTTP)
	if keyID != "inline" {
		t.Fatalf("主密钥 ID = %q, want inline", keyID)
	}
	if pub.N.BitLen() != priv.PublicKey.N.BitLen() {
		t.Fatal("内联密钥公钥不匹配")
	}
}

func TestKeyEntriesSkipped(t *testing.T) {
	// 重复 id / 缺少 id / path 与 pem 均为空的条目跳过，仅有效条目加载
	priv := mustTestRSA(t)
	pemStr := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)}))
	c := newTestCryptoCfg(t, &conf.Server_Crypto{
		Http: &conf.Server_Crypto_Protocol{
			Enabled:      true,
			ReplayWindow: durationpb.New(300 * time.Second),
			Keys: []*conf.Server_Crypto_Key{
				{Id: "", Path: writeTestPrivateKey(t)},    // 缺少 id：跳过
				{Id: "dup", Path: writeTestPrivateKey(t)}, // 首次加载成功
				{Id: "dup", Path: writeTestPrivateKey(t)}, // 重复 id：跳过
				{Id: "empty"},               // 无密钥值：跳过
				{Id: "inline", Pem: pemStr}, // 有效内联条目
			},
		},
	})
	keys := c.PublicKeys(ProtocolHTTP)
	if len(keys) != 2 {
		t.Fatalf("有效密钥数 = %d, want 2: %+v", len(keys), keys)
	}
	if keys[0].KeyID != "dup" || !keys[0].Primary {
		t.Fatalf("主密钥应为首个加载成功的 dup: %+v", keys)
	}
	if keys[1].KeyID != "inline" {
		t.Fatalf("次密钥应为 inline: %+v", keys)
	}
}

// ---------- 算法白名单门控 ----------

// newGatedCrypto 构造启用指定对称/非对称白名单的 Crypto（HTTP 链路）。
func newGatedCrypto(t *testing.T, algorithms, asymmetric []string) *Crypto {
	t.Helper()
	return newTestCryptoCfg(t, &conf.Server_Crypto{
		Http: newTestProtocol(true, writeTestPrivateKey(t), algorithms, asymmetric),
	})
}

// newWhitelistProtocol 构造禁用 none（仅 aes-256-gcm）且带明文白名单的 HTTP 链路配置。
func newWhitelistProtocol(t *testing.T, whitelist []string) *conf.Server_Crypto_Protocol {
	t.Helper()
	p := newTestProtocol(true, writeTestPrivateKey(t), []string{crypto.AlgorithmAESGCM}, nil)
	p.PlaintextWhitelist = whitelist
	return p
}

func TestAlgorithmsDefaultWhenEmpty(t *testing.T) {
	// 白名单为空使用内置默认：aes-256-gcm + none / rsa-oaep-sha256
	c := newGatedCrypto(t, nil, nil)
	s := c.httpState.Load()
	if !s.allowSym(crypto.AlgorithmAESGCM) || !s.allowSym(crypto.AlgorithmNone) {
		t.Fatal("默认对称白名单应含 aes-256-gcm 与 none")
	}
	if !s.allowAsym(crypto.AlgorithmRSAOAEP) {
		t.Fatal("默认非对称白名单应含 rsa-oaep-sha256")
	}
}

func TestDisableNoneRejectsPlainBody(t *testing.T) {
	// 白名单不含 none：携带 body 的明文请求拒绝
	c := newGatedCrypto(t, []string{crypto.AlgorithmAESGCM}, nil)
	r := httptest.NewRequest(http.MethodPost, "/v1/echo", bytes.NewReader([]byte(`{"message":"plain"}`)))
	r.Header.Set("Content-Type", "application/json")
	err := c.RequestDecoder()(r, &pingv1.PingReply{})
	if err == nil {
		t.Fatal("禁用 none 后明文请求应拒绝")
	}
	if kerrors.FromError(err).Code != 400 {
		t.Fatalf("err = %v, want 400", err)
	}
}

func TestDisableNoneRejectsNoEnvelopeRequests(t *testing.T) {
	// 白名单不含 none（口子闭合断言）：无信封 header 的明文请求 POST/GET 一律拒绝
	c := newGatedCrypto(t, []string{crypto.AlgorithmAESGCM}, nil)

	r := httptest.NewRequest(http.MethodGet, "/v1/ping", nil)
	r.Header.Set("Content-Type", "application/json")
	err := c.QueryDecoder()(r, &pingv1.PingRequest{})
	if err == nil {
		t.Fatal("禁用 none 后无信封 GET 应拒绝")
	}
	if kerrors.FromError(err).Code != 400 {
		t.Fatalf("err = %v, want 400", err)
	}

	r2 := httptest.NewRequest(http.MethodPost, "/v1/echo", bytes.NewReader([]byte(`{"message":"plain"}`)))
	r2.Header.Set("Content-Type", "application/json")
	if err := c.RequestDecoder()(r2, &pingv1.PingReply{}); err == nil {
		t.Fatal("禁用 none 后无信封 POST 应拒绝")
	}
}

func TestDisableNoneAllowsHeaderEnvelopeGET(t *testing.T) {
	// 白名单不含 none：携带有效信封 header 的 GET 放行并解出密钥（响应可加密）
	c := newGatedCrypto(t, []string{crypto.AlgorithmAESGCM}, nil)
	r, keys, _ := envelopeGetRequest(t, c, "/v1/ping", "page=2&size=10")

	var in pingv1.PingRequest
	if err := c.QueryDecoder()(r, &in); err != nil {
		t.Fatalf("信封 GET 不应被拒绝: %v", err)
	}
	if got := c.takeKeys(r); got == nil || !bytes.Equal(got.Encrypt, keys.Encrypt) {
		t.Fatal("信封 GET 应解出密钥供响应加密")
	}
}

func TestDisableNoneRejectsNoneAlgorithmEnvelope(t *testing.T) {
	// 白名单不含 none：algorithm=none 的已验签明文信封拒绝
	c := newGatedCrypto(t, []string{crypto.AlgorithmAESGCM}, nil)
	r, _ := plainSignedRequest(t, c, http.MethodPost, "/v1/echo", []byte(`{"message":"signed-plain"}`))
	err := c.RequestDecoder()(r, &pingv1.PingReply{})
	if err == nil {
		t.Fatal("禁用 none 后 none 算法信封应拒绝")
	}
	if kerrors.FromError(err).Code != 400 {
		t.Fatalf("err = %v, want 400", err)
	}
	if c.takeKeys(r) != nil {
		t.Fatal("拒绝后不应残留密钥")
	}
}

func TestNoneAlgorithmEnvelopeAllowed(t *testing.T) {
	// 白名单含 none：algorithm=none 的已验签明文信封放行（body 即明文），
	// 密钥照常分发，响应为 kE 加密信封
	c := newTestCrypto(t, true, writeTestPrivateKey(t))
	plain := []byte(`{"message":"signed-plain-ok"}`)
	r, clientKeys := plainSignedRequest(t, c, http.MethodPost, "/v1/echo", plain)

	var in pingv1.PingReply
	if err := c.RequestDecoder()(r, &in); err != nil {
		t.Fatalf("none 算法信封不应被拒绝: %v", err)
	}
	if in.GetMessage() != "signed-plain-ok" {
		t.Fatalf("明文字段不匹配: got %q", in.GetMessage())
	}
	rec := httptest.NewRecorder()
	if err := c.ResponseEncoder()(rec, r, &pingv1.PingReply{Message: "none-pong"}); err != nil {
		t.Fatalf("响应编码失败: %v", err)
	}
	var env crypto.Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("响应信封反序列化失败: %v", err)
	}
	data, err := crypto.OpenResponseEnvelope(&env, clientKeys, 300*time.Second)
	if err != nil {
		t.Fatalf("响应信封解密失败: %v", err)
	}
	if !bytes.Contains(data, []byte("none-pong")) {
		t.Fatalf("响应明文不匹配: %s", data)
	}
}

func TestHeaderEnvelopeGETFlow(t *testing.T) {
	// GET 信封往返：QueryDecoder 验签解出密钥 → 响应为 kE 加密信封 → 客户端解密
	c := newTestCrypto(t, true, writeTestPrivateKey(t))
	r, keys, _ := envelopeGetRequest(t, c, "/v1/ping", "b=2&a=1")

	var in pingv1.PingRequest
	if err := c.QueryDecoder()(r, &in); err != nil {
		t.Fatalf("GET 信封解码失败: %v", err)
	}
	rec := httptest.NewRecorder()
	if err := c.ResponseEncoder()(rec, r, &pingv1.PingReply{Message: "get-pong"}); err != nil {
		t.Fatalf("响应编码失败: %v", err)
	}
	var env crypto.Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("响应信封反序列化失败: %v", err)
	}
	data, err := crypto.OpenResponseEnvelope(&env, keys, 300*time.Second)
	if err != nil {
		t.Fatalf("GET 响应信封解密失败: %v", err)
	}
	if !bytes.Contains(data, []byte("get-pong")) {
		t.Fatalf("GET 响应明文不匹配: %s", data)
	}

	// 篡改签名：GET 信封拒绝且无密钥（错误响应保持明文）
	r2, _, _ := envelopeGetRequest(t, c, "/v1/ping", "")
	r2.Header.Set(crypto.HeaderSignature, "tampered-signature")
	if err := c.QueryDecoder()(r2, &pingv1.PingRequest{}); err == nil {
		t.Fatal("签名篡改的 GET 信封应拒绝")
	}
	if c.takeKeys(r2) != nil {
		t.Fatal("验签失败不应产生密钥")
	}
}

func TestDisableSymmetricAlgorithm(t *testing.T) {
	// 白名单不含 aes-256-gcm：加密信封请求拒绝
	c := newGatedCrypto(t, []string{crypto.AlgorithmNone}, nil)
	r, _, _ := envelopeRequest(t, c, []byte(`{"message":"x"}`))
	err := c.RequestDecoder()(r, &pingv1.PingReply{})
	if err == nil {
		t.Fatal("禁用对称算法后信封请求应拒绝")
	}
	if kerrors.FromError(err).Code != 400 {
		t.Fatalf("err = %v, want 400", err)
	}
}

func TestDisableAsymmetricAlgorithm(t *testing.T) {
	// 非对称白名单不含 rsa-oaep-sha256：密钥分发请求全拒（协商通道关闭）
	c := newGatedCrypto(t, nil, []string{"ecies"})
	r, _, _ := envelopeRequest(t, c, []byte(`{"message":"x"}`))
	err := c.RequestDecoder()(r, &pingv1.PingReply{})
	if err == nil {
		t.Fatal("禁用非对称算法后信封请求应拒绝")
	}
	if kerrors.FromError(err).Code != 400 {
		t.Fatalf("err = %v, want 400", err)
	}
}

func TestGRPCPlainRejectedWhenNoneDisabled(t *testing.T) {
	// gRPC 请求恒有消息体：禁用 none 后明文请求在 Middleware 层拒绝（codec 打标记）
	c := newTestCryptoCfg(t, &conf.Server_Crypto{
		Grpc: newTestProtocol(true, writeTestPrivateKey(t), []string{crypto.AlgorithmAESGCM}, nil),
	})
	codec := grpcCodec{c: c}
	req := &pingv1.PingReply{}
	if err := codec.Unmarshal([]byte(`{"message":"plain"}`), req); err != nil {
		t.Fatalf("codec 层明文解码不应报错: %v", err)
	}
	handler := func(ctx context.Context, req any) (any, error) { return req, nil }
	_, err := c.Middleware()(handler)(grpcServerCtx("/test.v1.EchoService/Echo"), req)
	if err == nil {
		t.Fatal("禁用 none 后 gRPC 明文请求应在中间件层拒绝")
	}
	if kerrors.FromError(err).Code != 400 {
		t.Fatalf("err = %v, want 400", err)
	}
}

func TestGRPCPlaintextWhitelist(t *testing.T) {
	// 明文白名单（禁 none）：命中 operation 的明文调用放行；信封调用拒绝（强制明文）
	p := newTestProtocol(true, writeTestPrivateKey(t), []string{crypto.AlgorithmAESGCM}, nil)
	p.PlaintextWhitelist = []string{echoFullMethod}
	c := newTestCryptoCfg(t, &conf.Server_Crypto{Grpc: p})
	codec := grpcCodec{c: c}
	handler := func(ctx context.Context, req any) (any, error) { return req, nil }
	mw := c.Middleware()(handler)

	// 命中白名单：明文调用放行
	req := &pingv1.PingReply{}
	if err := codec.Unmarshal([]byte(`{"message":"plain-ok"}`), req); err != nil {
		t.Fatalf("明文解码失败: %v", err)
	}
	reply, err := mw(grpcServerCtx(echoFullMethod), req)
	if err != nil {
		t.Fatalf("白名单明文调用不应拒绝: %v", err)
	}
	if reply.(*pingv1.PingReply).GetMessage() != "plain-ok" {
		t.Fatalf("白名单明文响应不匹配: got %q", reply.(*pingv1.PingReply).GetMessage())
	}

	// 命中白名单：信封调用拒绝且密钥已清理
	keys, err := crypto.NewKeyPair()
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}
	keyID, pub := cryptoPrimaryKey(t, c, ProtocolGRPC)
	env, err := crypto.NewRequestEnvelope([]byte(`{"message":"enc"}`), keys, pub, keyID, crypto.AlgorithmRSAOAEP, crypto.AlgorithmAESGCM)
	if err != nil {
		t.Fatalf("构造信封失败: %v", err)
	}
	envJSON, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("序列化信封失败: %v", err)
	}
	envReq := &pingv1.PingReply{}
	if err := codec.Unmarshal(envJSON, envReq); err != nil {
		t.Fatalf("codec 层信封解码不应报错: %v", err)
	}
	_, err = mw(grpcServerCtx(echoFullMethod), envReq)
	if err == nil {
		t.Fatal("白名单 operation 上的信封调用应拒绝")
	}
	if kerrors.FromError(err).Code != 400 {
		t.Fatalf("err = %v, want 400", err)
	}
	if c.takeKeys(envReq) != nil {
		t.Fatal("白名单信封拒绝后请求密钥应已清理")
	}
}

// grpcServerCtx 构造携带 operation 的 gRPC 服务端 transport 上下文。
func grpcServerCtx(operation string) context.Context {
	return transport.NewServerContext(context.Background(), &grpcFakeTransport{operation: operation})
}

// grpcFakeTransport 最小 Transporter 实现（单元测试用，头部返回 nil）。
type grpcFakeTransport struct{ operation string }

func (f *grpcFakeTransport) Kind() transport.Kind            { return transport.KindGRPC }
func (f *grpcFakeTransport) Endpoint() string                { return "grpc://127.0.0.1:9000" }
func (f *grpcFakeTransport) Operation() string               { return f.operation }
func (f *grpcFakeTransport) RequestHeader() transport.Header { return nil }
func (f *grpcFakeTransport) ReplyHeader() transport.Header   { return nil }

// ---------- 协议独立性 ----------

func TestProtocolIndependence(t *testing.T) {
	// HTTP 关闭、gRPC 开启：HTTP 编码钩子整体直通（信封按业务明文解码、
	// 不产生密钥），gRPC codec 正常门控与解密——两条链路互不影响
	c := newTestCryptoCfg(t, &conf.Server_Crypto{
		Http: &conf.Server_Crypto_Protocol{},
		Grpc: newTestProtocol(true, writeTestPrivateKey(t), nil, nil),
	})

	// HTTP 关闭：明文请求直通
	r := httptest.NewRequest(http.MethodPost, "/v1/echo", bytes.NewReader([]byte(`{"message":"plain"}`)))
	r.Header.Set("Content-Type", "application/json")
	var in pingv1.PingReply
	if err := c.RequestDecoder()(r, &in); err != nil {
		t.Fatalf("HTTP 关闭时明文解码失败: %v", err)
	}
	if c.takeKeys(r) != nil {
		t.Fatal("HTTP 关闭不应产生密钥")
	}

	// gRPC 开启：明文报文（none 默认允许）正常解码
	codec := grpcCodec{c: c}
	grpcIn := &pingv1.PingReply{}
	if err := codec.Unmarshal([]byte(`{"message":"grpc-plain"}`), grpcIn); err != nil {
		t.Fatalf("gRPC 开启时明文解码失败: %v", err)
	}
	if grpcIn.GetMessage() != "grpc-plain" {
		t.Fatalf("gRPC 明文字段不匹配: got %q", grpcIn.GetMessage())
	}

	// gRPC 开启：信封解密正常
	keys, err := crypto.NewKeyPair()
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}
	keyID, pub := cryptoPrimaryKey(t, c, ProtocolGRPC)
	env, err := crypto.NewRequestEnvelope([]byte(`{"message":"grpc-env"}`), keys, pub, keyID, crypto.AlgorithmRSAOAEP, crypto.AlgorithmAESGCM)
	if err != nil {
		t.Fatalf("构造信封失败: %v", err)
	}
	data, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("信封序列化失败: %v", err)
	}
	grpcEnv := &pingv1.PingReply{}
	if err := codec.Unmarshal(data, grpcEnv); err != nil {
		t.Fatalf("gRPC 信封解码失败: %v", err)
	}
	if grpcEnv.GetMessage() != "grpc-env" {
		t.Fatalf("gRPC 信封明文不匹配: got %q", grpcEnv.GetMessage())
	}
}

// ---------- 密钥轮换（中间件层） ----------

func TestKeyRotationDecryption(t *testing.T) {
	// 主密钥 k2026 + 轮换期旧密钥 k2025：旧客户端用旧公钥 + 旧 key_id
	// 加密仍可解密；未知 key_id 拒绝
	oldPriv := mustTestRSA(t)
	oldPath := writeTestPrivateKeyFile(t, oldPriv)
	newPath := writeTestPrivateKey(t)
	c := newTestCryptoCfg(t, &conf.Server_Crypto{
		Http: &conf.Server_Crypto_Protocol{
			Enabled:      true,
			ReplayWindow: durationpb.New(300 * time.Second),
			Keys: []*conf.Server_Crypto_Key{
				{Id: "k2026", Path: newPath}, // 主密钥
				{Id: "k2025", Path: oldPath}, // 轮换期旧密钥
			},
		},
	})
	keys := c.PublicKeys(ProtocolHTTP)
	if len(keys) != 2 || keys[0].KeyID != "k2026" || !keys[0].Primary || keys[1].KeyID != "k2025" || keys[1].Primary {
		t.Fatalf("密钥环信息不正确: %+v", keys)
	}

	// 旧密钥解密
	plain := []byte(`{"message":"old-key"}`)
	var oldPubKey *rsa.PublicKey
	for _, k := range keys {
		if k.KeyID == "k2025" {
			oldPubKey = parsePEMPublicKey(t, k.PEM)
		}
	}
	if oldPubKey == nil {
		t.Fatal("旧密钥公钥缺失")
	}
	r, clientKeys, _ := envelopeRequestWithID(t, c, plain, oldPubKey, "k2025")
	var in pingv1.PingReply
	if err := c.RequestDecoder()(r, &in); err != nil {
		t.Fatalf("旧密钥信封解码失败: %v", err)
	}
	if in.GetMessage() != "old-key" {
		t.Fatalf("旧密钥解密明文不匹配: got %q", in.GetMessage())
	}
	// 旧密钥请求的响应同样可用其 kE 解密
	rec := httptest.NewRecorder()
	if err := c.ResponseEncoder()(rec, r, &pingv1.PingReply{Message: "old-pong"}); err != nil {
		t.Fatalf("响应编码失败: %v", err)
	}
	var env crypto.Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("响应信封反序列化失败: %v", err)
	}
	data, err := crypto.OpenResponseEnvelope(&env, clientKeys, 300*time.Second)
	if err != nil {
		t.Fatalf("旧密钥响应解密失败: %v", err)
	}
	if !bytes.Contains(data, []byte("old-pong")) {
		t.Fatalf("旧密钥响应明文不匹配: %s", data)
	}

	// 未知 key_id 拒绝
	_, newPub := cryptoPrimaryKey(t, c, ProtocolHTTP)
	r2, _, _ := envelopeRequestWithID(t, c, plain, newPub, "unknown")
	if err := c.RequestDecoder()(r2, &pingv1.PingReply{}); err == nil {
		t.Fatal("未知 key_id 应拒绝")
	}
}

// ---------- 非对称算法与密钥配对 ----------

func TestKeyAlgorithmPairing(t *testing.T) {
	c := newTestCrypto(t, true, writeTestPrivateKey(t))

	// 公钥分发数据源携带条目配对算法（条目缺省 rsa-oaep-sha256）
	for _, k := range c.PublicKeys(ProtocolHTTP) {
		if k.Algorithm != crypto.AlgorithmRSAOAEP {
			t.Fatalf("公钥条目 %q 算法 = %q, want rsa-oaep-sha256", k.KeyID, k.Algorithm)
		}
	}

	// 借壳拒绝：使用合法 key_id 但 header 声明其他非对称算法，与条目配对算法
	// 不一致（按真实 kD 重签，穿过验签层到达配对校验）
	keys, err := crypto.NewKeyPair()
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}
	_, pub := cryptoPrimaryKey(t, c, ProtocolHTTP)
	header, body, err := crypto.SignHeaderEnvelope(http.MethodPost, "/v1/echo", "", []byte(`{"message":"x"}`), keys, pub, "test")
	if err != nil {
		t.Fatalf("构造信封失败: %v", err)
	}
	header.Set(crypto.HeaderKeyAlgorithm, "sm2")
	mac := hmac.New(sha256.New, keys.Decrypt)
	mac.Write([]byte(crypto.HeaderSignatureString(http.MethodPost, "/v1/echo", "",
		"test", "sm2", header.Get(crypto.HeaderAlgorithm),
		header.Get(crypto.HeaderIV), header.Get(crypto.HeaderTimestamp), body)))
	header.Set(crypto.HeaderSignature, base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	r := httptest.NewRequest(http.MethodPost, "/v1/echo", bytes.NewReader(body))
	setEnvelopeHeaders(r, header)
	err = c.RequestDecoder()(r, &pingv1.PingReply{})
	if err == nil {
		t.Fatal("算法配对不一致应拒绝")
	}
	if kerrors.FromError(err).Code != 400 {
		t.Fatalf("err = %v, want 400", err)
	}
}

// ---------- 加解密体验页组件 ----------

func TestPlaygroundAsymmetricRoundtrip(t *testing.T) {
	c := newTestCrypto(t, true, writeTestPrivateKey(t))
	keyID, _ := cryptoPrimaryKey(t, c, ProtocolHTTP)

	plain := "asymmetric-playground"
	cipherText, err := c.EncryptAsymmetric(ProtocolHTTP, keyID, crypto.AlgorithmRSAOAEP, []byte(plain))
	if err != nil {
		t.Fatalf("公钥加密失败: %v", err)
	}
	got, err := c.DecryptAsymmetric(ProtocolHTTP, keyID, crypto.AlgorithmRSAOAEP, cipherText)
	if err != nil {
		t.Fatalf("私钥解密失败: %v", err)
	}
	if string(got) != plain {
		t.Fatalf("解密明文不匹配: got %q", got)
	}

	// 未知 key_id / 超长明文 / 借壳算法报错
	if _, err := c.EncryptAsymmetric(ProtocolHTTP, "unknown", crypto.AlgorithmRSAOAEP, []byte("x")); err == nil {
		t.Fatal("未知 key_id 应报错")
	}
	if _, err := c.EncryptAsymmetric(ProtocolHTTP, keyID, "sm2", []byte("x")); err == nil {
		t.Fatal("算法配对不一致应报错")
	}
	if _, err := c.EncryptAsymmetric(ProtocolHTTP, keyID, crypto.AlgorithmRSAOAEP, make([]byte, 512)); err == nil {
		t.Fatal("超长明文应报错")
	}
}

func TestPlaygroundSimulateEnvelope(t *testing.T) {
	c := newTestCrypto(t, true, writeTestPrivateKey(t))
	keyID, _ := cryptoPrimaryKey(t, c, ProtocolHTTP)

	plain := []byte(`{"message":"simulate"}`)
	sim, err := c.SimulateEnvelope(ProtocolHTTP, keyID, crypto.AlgorithmRSAOAEP, crypto.AlgorithmAESGCM, plain)
	if err != nil {
		t.Fatalf("信封模拟失败: %v", err)
	}
	if sim.Error != "" {
		t.Fatalf("服务端管道拒绝: %s", sim.Error)
	}
	if !sim.Verified {
		t.Fatal("交互验证未通过")
	}
	if len(sim.Steps) < 10 {
		t.Fatalf("步骤数 = %d, want >= 10", len(sim.Steps))
	}
	// 请求信封输出为 header 键值集（七项齐全），响应信封仍为 body JSON
	if len(sim.RequestHeaders) != 7 {
		t.Fatalf("请求 header 键值数 = %d, want 7: %+v", len(sim.RequestHeaders), sim.RequestHeaders)
	}
	if sim.RequestHeaders[crypto.HeaderIV] == "" || sim.RequestHeaders[crypto.HeaderSignature] == "" {
		t.Fatal("请求 header 信封缺少 iv/签名材料")
	}
	if sim.ResponseEnvelope == "" {
		t.Fatal("响应信封 JSON 缺失")
	}

	// 未知 key_id 报错
	if _, err := c.SimulateEnvelope(ProtocolHTTP, "unknown", crypto.AlgorithmRSAOAEP, crypto.AlgorithmAESGCM, plain); err == nil {
		t.Fatal("未知 key_id 应报错")
	}
}

func TestPlaintextWhitelistPlayground(t *testing.T) {
	// 明文白名单：禁用 none（禁明文）后，命中 /playground/** 的明文请求仍可解码
	c := newTestCryptoCfg(t, &conf.Server_Crypto{
		Http: newWhitelistProtocol(t, []string{PlaygroundPathPrefix + "/**"}),
	})
	r := httptest.NewRequest(http.MethodPost, PlaygroundPathPrefix+"/api/symmetric/encrypt",
		bytes.NewReader([]byte(`{"key":"x","plaintext":"y"}`)))
	r.Header.Set("Content-Type", "application/json")
	var req struct {
		Key       string `json:"key"`
		Plaintext string `json:"plaintext"`
	}
	if err := c.RequestDecoder()(r, &req); err != nil {
		t.Fatalf("白名单明文请求不应被拒绝: %v", err)
	}
	if req.Key != "x" || req.Plaintext != "y" {
		t.Fatalf("白名单请求解码不匹配: %+v", req)
	}
}

func TestPlaintextWhitelistPrefixBoundary(t *testing.T) {
	// 前缀匹配边界：/playground 前缀不误匹配 /playgroundfoo
	c := newTestCryptoCfg(t, &conf.Server_Crypto{
		Http: newWhitelistProtocol(t, []string{PlaygroundPathPrefix + "/**"}),
	})
	if c.httpState.Load().allowPlain("/playgroundfoo") {
		t.Fatal("/playgroundfoo 不应命中 /playground/** 前缀")
	}
	if !c.httpState.Load().allowPlain("/playground") || !c.httpState.Load().allowPlain("/playground/api/keys") {
		t.Fatal("前缀及其 / 子路径应命中白名单")
	}
}

func TestPlaintextWhitelistEnvelopeRejected(t *testing.T) {
	// 明文白名单强制明文：命中路径上的信封请求（header 形态）拒绝
	c := newTestCryptoCfg(t, &conf.Server_Crypto{
		Http: newWhitelistProtocol(t, []string{"/v1/echo"}),
	})
	r, _, _ := envelopeRequest(t, c, []byte(`{"message":"enc"}`))
	err := c.RequestDecoder()(r, &pingv1.PingReply{})
	if err == nil {
		t.Fatal("白名单路径上的信封请求应拒绝")
	}
	if kerrors.FromError(err).Code != 400 {
		t.Fatalf("err = %v, want 400", err)
	}
}

func TestCompileWhitelist(t *testing.T) {
	// /** 编译为前缀条目（/** 编译为空前缀命中一切），其余精确匹配，空串丢弃
	exact, prefixes := compileWhitelist([]string{"/a/b", "/c/**", "/**", ""})
	if _, ok := exact["/a/b"]; !ok {
		t.Fatal("精确条目 /a/b 缺失")
	}
	if len(prefixes) != 2 || prefixes[0] != "/c" || prefixes[1] != "" {
		t.Fatalf("prefixes = %v, want [/c ]", prefixes)
	}
}
