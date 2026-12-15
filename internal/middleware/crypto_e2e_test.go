package middleware

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	kgrpc "github.com/go-kratos/kratos/v3/transport/grpc"
	khttp "github.com/go-kratos/kratos/v3/transport/http"

	enc "github.com/go-kratos/kratos/v3/encoding"
	kratosprotojson "github.com/go-kratos/kratos/v3/encoding/protojson"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	grpcEncoding "google.golang.org/grpc/encoding"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"

	pingv1 "go_template/api/ping/v1"
	"go_template/internal/conf"
	"go_template/pkg/crypto"
)

// ---------- HTTP 端到端 ----------

// startTestHTTPServer 启动真实 kratos HTTP server（回显接口 + 公钥接口，
// 挂载 crypto 编码钩子），返回监听地址。
// 回显接口手写生成 handler 的标准形态（Bind -> 中间件链 -> Result）：
// POST 经 ctx.Bind（body 解码钩子）解密文 body，GET 经 ctx.BindQuery
// （查询参数解码钩子，生成代码对 GET 路由的绑定形态）验证 header 信封。
func startTestHTTPServer(t *testing.T, c *Crypto) string {
	t.Helper()
	srv := khttp.NewServer(
		khttp.Address("127.0.0.1:0"),
		khttp.Middleware(Recovery()),
		khttp.RequestDecoder(c.RequestDecoder()),
		khttp.RequestQueryDecoder(c.QueryDecoder()),
		khttp.ResponseEncoder(c.ResponseEncoder()),
		khttp.ErrorEncoder(c.ErrorEncoder()),
	)
	r := srv.Route("/")
	echo := func(ctx khttp.Context, in *pingv1.PingReply) error {
		h := ctx.Middleware(func(ctx context.Context, req any) (any, error) {
			return &pingv1.PingReply{Message: "echo:" + req.(*pingv1.PingReply).GetMessage()}, nil
		})
		out, err := h(ctx, in)
		if err != nil {
			return err
		}
		return ctx.Result(200, out)
	}
	r.Handle("POST", "/v1/echo", func(ctx khttp.Context) error {
		var in pingv1.PingReply
		if err := ctx.Bind(&in); err != nil {
			return err
		}
		return echo(ctx, &in)
	})
	r.Handle("GET", "/v1/echo", func(ctx khttp.Context) error {
		var in pingv1.PingReply
		if err := ctx.BindQuery(&in); err != nil {
			return err
		}
		return echo(ctx, &in)
	})
	// 测试专用公钥接口：模拟 CryptoService.GetPublicKey（明文访问，双密钥集）
	r.Handle("GET", "/v1/crypto/key", func(ctx khttp.Context) error {
		type keyItem struct {
			KeyID   string `json:"key_id"`
			PEM     string `json:"public_key"`
			Primary bool   `json:"primary"`
		}
		build := func(keys []PublicKeyInfo) []keyItem {
			items := make([]keyItem, 0, len(keys))
			for _, k := range keys {
				items = append(items, keyItem{KeyID: k.KeyID, PEM: k.PEM, Primary: k.Primary})
			}
			return items
		}
		return ctx.Result(200, map[string]any{
			"http": map[string]any{"keys": build(c.PublicKeys(ProtocolHTTP))},
			"grpc": map[string]any{"keys": build(c.PublicKeys(ProtocolGRPC))},
		})
	})
	ep, err := srv.Endpoint() // 先创建监听器，Start 在后台接管
	if err != nil {
		t.Fatalf("解析监听地址失败: %v", err)
	}
	go func() { _ = srv.Start(context.Background()) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Stop(ctx)
	})
	return "http://" + ep.Host
}

// e2ePublicKeyInfo 公钥接口返回的密钥信息（客户端视角）。
type e2ePublicKeyInfo struct {
	KeyID   string
	Pub     *rsa.PublicKey
	Primary bool
}

// e2eKeySets 公钥接口返回的双链路密钥集（HTTP 与 gRPC 完全独立）。
type e2eKeySets struct {
	HTTP []e2ePublicKeyInfo
	GRPC []e2ePublicKeyInfo
}

// e2eFetchKeys 端到端拉取公钥接口（明文 GET）并解析双链路密钥集；
// 服务启动存在毫秒级竞态，前几次请求重试。
func e2eFetchKeys(t *testing.T, base string) e2eKeySets {
	t.Helper()
	var (
		out struct {
			HTTP struct {
				Keys []struct {
					KeyID     string `json:"key_id"`
					PublicKey string `json:"public_key"`
					Primary   bool   `json:"primary"`
				} `json:"keys"`
			} `json:"http"`
			GRPC struct {
				Keys []struct {
					KeyID     string `json:"key_id"`
					PublicKey string `json:"public_key"`
					Primary   bool   `json:"primary"`
				} `json:"keys"`
			} `json:"grpc"`
		}
		lastErr error
	)
	parse := func(items []struct {
		KeyID     string `json:"key_id"`
		PublicKey string `json:"public_key"`
		Primary   bool   `json:"primary"`
	}) []e2ePublicKeyInfo {
		infos := make([]e2ePublicKeyInfo, 0, len(items))
		for _, k := range items {
			infos = append(infos, e2ePublicKeyInfo{
				KeyID:   k.KeyID,
				Pub:     parsePEMPublicKey(t, k.PublicKey),
				Primary: k.Primary,
			})
		}
		return infos
	}
	for range 20 {
		resp, err := http.Get(base + "/v1/crypto/key")
		if err != nil {
			lastErr = err
			time.Sleep(50 * time.Millisecond)
			continue
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			lastErr = err
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if err := json.Unmarshal(body, &out); err != nil {
			lastErr = err
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if len(out.HTTP.Keys) == 0 {
			t.Fatalf("公钥接口返回空 HTTP 密钥列表: %s", body)
		}
		if len(out.GRPC.Keys) == 0 {
			t.Fatalf("公钥接口返回空 gRPC 密钥列表: %s", body)
		}
		return e2eKeySets{HTTP: parse(out.HTTP.Keys), GRPC: parse(out.GRPC.Keys)}
	}
	t.Fatalf("拉取公钥失败: %v", lastErr)
	return e2eKeySets{}
}

// e2eSetEnvelopeHeaders 将信封 header 逐项写入请求。
func e2eSetEnvelopeHeaders(req *http.Request, header http.Header) {
	for k, vs := range header {
		for _, v := range vs {
			req.Header.Set(k, v)
		}
	}
}

// e2ePostEnvelope 客户端按 v2 协议构造 header 信封并 POST（body 为密文二进制），
// 返回响应体。
func e2ePostEnvelope(t *testing.T, base string, plain []byte, keys *crypto.KeyPair, keyInfo e2ePublicKeyInfo) ([]byte, int) {
	t.Helper()
	header, body, err := crypto.SignHeaderEnvelope(http.MethodPost, "/v1/echo", "", plain, keys, keyInfo.Pub, keyInfo.KeyID)
	if err != nil {
		t.Fatalf("构造 header 信封失败: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, base+"/v1/echo", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("构造请求失败: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	e2eSetEnvelopeHeaders(req, header)
	return e2eDo(t, req)
}

// e2eGetEnvelope 客户端按 v2 协议构造 header 信封并 GET（无 body、不发 iv，
// query 参与签名），返回响应体。
func e2eGetEnvelope(t *testing.T, base, path, rawQuery string, keys *crypto.KeyPair, keyInfo e2ePublicKeyInfo) ([]byte, int) {
	t.Helper()
	header, _, err := crypto.SignHeaderEnvelope(http.MethodGet, path, rawQuery, nil, keys, keyInfo.Pub, keyInfo.KeyID)
	if err != nil {
		t.Fatalf("构造 GET header 信封失败: %v", err)
	}
	u := base + path
	if rawQuery != "" {
		u += "?" + rawQuery
	}
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		t.Fatalf("构造请求失败: %v", err)
	}
	req.Header.Set("Accept", "application/json")
	e2eSetEnvelopeHeaders(req, header)
	return e2eDo(t, req)
}

// e2eDo 发送请求并读取响应体。
func e2eDo(t *testing.T, req *http.Request) ([]byte, int) {
	t.Helper()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("请求发送失败: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("读取响应失败: %v", err)
	}
	return body, resp.StatusCode
}

// e2eOpenResponse 客户端解密响应信封，返回响应明文。
func e2eOpenResponse(t *testing.T, body []byte, keys *crypto.KeyPair) []byte {
	t.Helper()
	var env crypto.Envelope
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("响应信封反序列化失败: %v", err)
	}
	plain, err := crypto.OpenResponseEnvelope(&env, keys, 300*time.Second)
	if err != nil {
		t.Fatalf("响应信封解密失败: %v", err)
	}
	return plain
}

func TestHTTPEndToEndEnvelope(t *testing.T) {
	c := newTestCrypto(t, true, writeTestPrivateKey(t))
	base := startTestHTTPServer(t, c)

	// 1. 端到端拉取公钥（明文 GET，双链路密钥集）
	keysInfo := e2eFetchKeys(t, base)
	if len(keysInfo.HTTP) != 1 || !keysInfo.HTTP[0].Primary {
		t.Fatalf("HTTP 密钥列表不正确: %+v", keysInfo.HTTP)
	}

	// 2. 客户端按协议构造加密 header 信封请求（HTTP 链路密钥）
	keys, err := crypto.NewKeyPair()
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}
	body, status := e2ePostEnvelope(t, base, []byte(`{"message":"http-e2e"}`), keys, keysInfo.HTTP[0])
	if status != http.StatusOK {
		t.Fatalf("status = %d, body = %s", status, body)
	}

	// 3. 客户端解密响应信封并校验明文
	plain := e2eOpenResponse(t, body, keys)
	var reply struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal(plain, &reply); err != nil {
		t.Fatalf("响应明文反序列化失败: %v", err)
	}
	if reply.Message != "echo:http-e2e" {
		t.Fatalf("响应明文不匹配: got %q", reply.Message)
	}

	// 4. GET header 信封往返（query 参与签名，多参数乱序发送）：响应为 kE 加密信封
	getKeys, err := crypto.NewKeyPair()
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}
	getBody, status := e2eGetEnvelope(t, base, "/v1/echo", "b=2&a=1&message=get", getKeys, keysInfo.HTTP[0])
	if status != http.StatusOK {
		t.Fatalf("GET 信封 status = %d, body = %s", status, getBody)
	}
	getPlain := e2eOpenResponse(t, getBody, getKeys)
	if !bytes.Contains(getPlain, []byte("echo:get")) {
		t.Fatalf("GET 响应明文不匹配: %s", getPlain)
	}

	// 5. 无信封 GET（none 允许）响应保持明文
	resp2, err := http.Get(base + "/v1/crypto/key")
	if err != nil {
		t.Fatalf("公钥接口请求失败: %v", err)
	}
	defer resp2.Body.Close()
	body2, _ := io.ReadAll(resp2.Body)
	if crypto.IsEnvelope(body2) {
		t.Fatal("无信封请求的响应不应被加密")
	}
}

func TestHTTPEndToEndKeyRotation(t *testing.T) {
	// 轮换端到端：主密钥 k2026 + 旧密钥 k2025；公钥接口返回两个条目并以
	// primary 标记主密钥；旧客户端用旧公钥 + 旧 key_id 的信封仍可完成全链路
	oldPriv := mustTestRSA(t)
	c := newTestCryptoCfg(t, &conf.Server_Crypto{
		Http: &conf.Server_Crypto_Protocol{
			Enabled:      true,
			ReplayWindow: durationpb.New(300 * time.Second),
			Keys: []*conf.Server_Crypto_Key{
				{Id: "k2026", Path: writeTestPrivateKey(t)},
				{Id: "k2025", Path: writeTestPrivateKeyFile(t, oldPriv)},
			},
		},
	})
	base := startTestHTTPServer(t, c)

	keysInfo := e2eFetchKeys(t, base)
	if len(keysInfo.HTTP) != 2 {
		t.Fatalf("HTTP 密钥列表数量 = %d, want 2: %+v", len(keysInfo.HTTP), keysInfo.HTTP)
	}
	var primary, old e2ePublicKeyInfo
	for _, k := range keysInfo.HTTP {
		if k.Primary {
			primary = k
		} else {
			old = k
		}
	}
	if primary.KeyID != "k2026" || old.KeyID != "k2025" {
		t.Fatalf("主/旧密钥 ID 不正确: primary=%q old=%q", primary.KeyID, old.KeyID)
	}

	// 旧密钥客户端完成加密请求与解密响应全链路
	keys, err := crypto.NewKeyPair()
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}
	body, status := e2ePostEnvelope(t, base, []byte(`{"message":"rotation-e2e"}`), keys, old)
	if status != http.StatusOK {
		t.Fatalf("旧密钥加密请求 status = %d, body = %s", status, body)
	}
	plain := e2eOpenResponse(t, body, keys)
	if !bytes.Contains(plain, []byte("echo:rotation-e2e")) {
		t.Fatalf("旧密钥响应明文不匹配: %s", plain)
	}

	// 主密钥客户端同样可完成全链路
	keys2, err := crypto.NewKeyPair()
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}
	body2, status2 := e2ePostEnvelope(t, base, []byte(`{"message":"primary-e2e"}`), keys2, primary)
	if status2 != http.StatusOK {
		t.Fatalf("主密钥加密请求 status = %d, body = %s", status2, body2)
	}
	if !bytes.Contains(e2eOpenResponse(t, body2, keys2), []byte("echo:primary-e2e")) {
		t.Fatal("主密钥响应明文不匹配")
	}
}

func TestHTTPEndToEndDecryptFailure(t *testing.T) {
	c := newTestCrypto(t, true, writeTestPrivateKey(t))
	base := startTestHTTPServer(t, c)
	keyInfo := e2eFetchKeys(t, base).HTTP[0]

	keys, err := crypto.NewKeyPair()
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}
	header, body, err := crypto.SignHeaderEnvelope(http.MethodPost, "/v1/echo", "", []byte(`{"message":"x"}`), keys, keyInfo.Pub, keyInfo.KeyID)
	if err != nil {
		t.Fatalf("构造信封失败: %v", err)
	}
	header.Set(crypto.HeaderSignature, "invalid-signature")
	req, err := http.NewRequest(http.MethodPost, base+"/v1/echo", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("构造请求失败: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	e2eSetEnvelopeHeaders(req, header)

	respBody, status := e2eDo(t, req)
	if status != http.StatusBadRequest {
		t.Errorf("签名非法 status = %d, want 400", status)
	}
	if crypto.IsEnvelope(respBody) {
		t.Error("解密失败时未获得密钥，错误响应不应被加密")
	}
}

func TestHTTPEndToEndDisableNone(t *testing.T) {
	// 白名单不含 none：无信封 header 的明文请求 POST/GET 一律拒绝（口子闭合）；
	// 携带信封 header 的 POST/GET 不受影响
	c := newTestCryptoCfg(t, &conf.Server_Crypto{
		Http: newTestProtocol(true, writeTestPrivateKey(t), []string{crypto.AlgorithmAESGCM}, nil),
	})
	base := startTestHTTPServer(t, c)
	keyInfo := e2eFetchKeys(t, base).HTTP[0]

	// 无信封明文 POST 拒绝
	respBody, status := e2eDo(t, func() *http.Request {
		req, _ := http.NewRequest(http.MethodPost, base+"/v1/echo", bytes.NewReader([]byte(`{"message":"plain"}`)))
		req.Header.Set("Content-Type", "application/json")
		return req
	}())
	if status != http.StatusBadRequest {
		t.Errorf("无信封明文 POST status = %d, want 400", status)
	}
	if crypto.IsEnvelope(respBody) {
		t.Error("明文拒绝响应不应被加密")
	}

	// 无信封明文 GET 拒绝（v1 的 GET 放行分支已删除）
	_, status = e2eDo(t, func() *http.Request {
		req, _ := http.NewRequest(http.MethodGet, base+"/v1/echo?message=plain", nil)
		return req
	}())
	if status != http.StatusBadRequest {
		t.Errorf("无信封明文 GET status = %d, want 400", status)
	}

	// 信封 POST 正常往返
	keys, err := crypto.NewKeyPair()
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}
	body, status := e2ePostEnvelope(t, base, []byte(`{"message":"none-disabled"}`), keys, keyInfo)
	if status != http.StatusOK {
		t.Fatalf("加密请求 status = %d, body = %s", status, body)
	}
	if !bytes.Contains(e2eOpenResponse(t, body, keys), []byte("echo:none-disabled")) {
		t.Fatal("加密请求响应明文不匹配")
	}

	// 信封 GET 正常往返，响应为 kE 加密信封
	getKeys, err := crypto.NewKeyPair()
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}
	getBody, status := e2eGetEnvelope(t, base, "/v1/echo", "message=get-enc", getKeys, keyInfo)
	if status != http.StatusOK {
		t.Fatalf("GET 信封 status = %d, body = %s", status, getBody)
	}
	if !bytes.Contains(e2eOpenResponse(t, getBody, getKeys), []byte("echo:get-enc")) {
		t.Fatal("GET 信封响应明文不匹配")
	}
}

func TestHTTPEndToEndPlaintextWhitelist(t *testing.T) {
	// 明文白名单强制明文：命中路径明文放行（禁 none）且响应明文，信封请求拒绝
	c := newTestCryptoCfg(t, &conf.Server_Crypto{
		Http: newWhitelistProtocol(t, []string{"/v1/echo"}),
	})
	base := startTestHTTPServer(t, c)
	keyInfo := e2eFetchKeys(t, base).HTTP[0]

	// 明文请求放行，响应明文
	respBody, status := e2eDo(t, func() *http.Request {
		req, _ := http.NewRequest(http.MethodPost, base+"/v1/echo", bytes.NewReader([]byte(`{"message":"plain-ok"}`)))
		req.Header.Set("Content-Type", "application/json")
		return req
	}())
	if status != http.StatusOK {
		t.Fatalf("白名单明文请求 status = %d, want 200", status)
	}
	if crypto.IsEnvelope(respBody) {
		t.Fatal("白名单明文请求的响应不应被加密")
	}
	if !bytes.Contains(respBody, []byte("echo:plain-ok")) {
		t.Fatalf("白名单明文响应内容不匹配: %s", respBody)
	}

	// 信封请求拒绝（响应保持明文错误报文）
	keys, err := crypto.NewKeyPair()
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}
	body, status := e2ePostEnvelope(t, base, []byte(`{"message":"enc"}`), keys, keyInfo)
	if status != http.StatusBadRequest {
		t.Fatalf("白名单路径信封请求 status = %d, body = %s", status, body)
	}
	if crypto.IsEnvelope(body) {
		t.Error("白名单拒绝响应不应被加密")
	}

	// 信封 GET 同样拒绝
	getKeys, err := crypto.NewKeyPair()
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}
	_, status = e2eGetEnvelope(t, base, "/v1/echo", "message=get-enc", getKeys, keyInfo)
	if status != http.StatusBadRequest {
		t.Fatalf("白名单路径 GET 信封 status = %d, want 400", status)
	}
}

func TestHTTPEndToEndNoneAllowed(t *testing.T) {
	// 白名单含 none（默认）：携带 body 的明文请求成功且响应明文；信封请求同样可用
	c := newTestCrypto(t, true, writeTestPrivateKey(t))
	base := startTestHTTPServer(t, c)
	keysInfo := e2eFetchKeys(t, base)

	// 明文请求成功，响应明文（无信封）
	respBody, status := e2eDo(t, func() *http.Request {
		req, _ := http.NewRequest(http.MethodPost, base+"/v1/echo", bytes.NewReader([]byte(`{"message":"plain-ok"}`)))
		req.Header.Set("Content-Type", "application/json")
		return req
	}())
	if status != http.StatusOK {
		t.Fatalf("明文请求 status = %d, want 200", status)
	}
	if crypto.IsEnvelope(respBody) {
		t.Fatal("明文请求的响应不应被加密")
	}
	if !bytes.Contains(respBody, []byte("echo:plain-ok")) {
		t.Fatalf("明文响应内容不匹配: %s", respBody)
	}

	// 加密请求同样正常往返
	keys, err := crypto.NewKeyPair()
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}
	body, status := e2ePostEnvelope(t, base, []byte(`{"message":"mixed-ok"}`), keys, keysInfo.HTTP[0])
	if status != http.StatusOK {
		t.Fatalf("加密请求 status = %d, body = %s", status, body)
	}
	if !bytes.Contains(e2eOpenResponse(t, body, keys), []byte("echo:mixed-ok")) {
		t.Fatal("加密请求响应明文不匹配")
	}
}

// ---------- gRPC 端到端 ----------

// echoFullMethod 测试回显方法的完整路径。
const echoFullMethod = "/test.v1.EchoService/Echo"

// echoServer 测试回显服务接口（gRPC ServiceDesc HandlerType 校验用）。
type echoServer interface {
	Echo(context.Context, *pingv1.PingReply) (*pingv1.PingReply, error)
}

type echoService struct{}

func (echoService) Echo(_ context.Context, req *pingv1.PingReply) (*pingv1.PingReply, error) {
	return &pingv1.PingReply{Message: "echo:" + req.GetMessage()}, nil
}

// echoHandler 手写 unary handler（与生成代码形态一致：解码 -> 拦截器链）。
func echoHandler(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(pingv1.PingReply)
	if err := dec(in); err != nil {
		return nil, err
	}
	final := func(ctx context.Context, req any) (any, error) {
		return srv.(echoServer).Echo(ctx, req.(*pingv1.PingReply))
	}
	if interceptor == nil {
		return final(ctx, in)
	}
	info := &grpc.UnaryServerInfo{Server: srv, FullMethod: echoFullMethod}
	return interceptor(ctx, in, info, final)
}

var echoServiceDesc = grpc.ServiceDesc{
	ServiceName: "test.v1.EchoService",
	HandlerType: (*echoServer)(nil),
	Methods: []grpc.MethodDesc{{
		MethodName: "Echo",
		Handler:    echoHandler,
	}},
	Metadata: "test",
}

// startTestGRPCServer 启动真实 kratos gRPC server（手写回显服务 + crypto
// 中间件），返回监听地址 host:port。服务端 codec 在此运行期注册，
// 与生产路径 NewCrypto 的注册行为一致（覆盖 kratos 默认 "json" codec）。
func startTestGRPCServer(t *testing.T, c *Crypto) string {
	t.Helper()
	grpcEncoding.RegisterCodec(grpcCodec{c: c})
	srv := kgrpc.NewServer(
		kgrpc.Address("127.0.0.1:0"),
		kgrpc.Middleware(c.Middleware()),
	)
	srv.RegisterService(&echoServiceDesc, echoService{})
	ep, err := srv.Endpoint()
	if err != nil {
		t.Fatalf("解析监听地址失败: %v", err)
	}
	go func() { _ = srv.Start(context.Background()) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Stop(ctx)
	})
	return ep.Host
}

// envelopeClientCodec 客户端信封 codec：持有客户端生成的密钥对、所用公钥
// 与密钥 ID，经 grpc.ForceCodec 按调用注入（模拟真实客户端按协议实现的方向：
// 请求用 kD 加密，响应用 kE 解密）。
type envelopeClientCodec struct {
	keys  *crypto.KeyPair
	pub   *rsa.PublicKey
	keyID string
}

func (m envelopeClientCodec) Marshal(v any) ([]byte, error) {
	data, err := enc.GetCodec(kratosprotojson.Name).Marshal(v)
	if err != nil {
		return nil, err
	}
	env, err := crypto.NewRequestEnvelope(data, m.keys, m.pub, m.keyID, crypto.AlgorithmRSAOAEP, crypto.AlgorithmAESGCM)
	if err != nil {
		return nil, err
	}
	return json.Marshal(env)
}

func (m envelopeClientCodec) Unmarshal(data []byte, v any) error {
	var env crypto.Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return err
	}
	plain, err := crypto.OpenResponseEnvelope(&env, m.keys, 300*time.Second)
	if err != nil {
		return err
	}
	return enc.GetCodec(kratosprotojson.Name).Unmarshal(plain, v)
}

// Name 与服务端 codec 同名（"json"），保证服务端按 content-subtype 选到
// 解密 codec。
func (m envelopeClientCodec) Name() string { return "json" }

// plainClientCodec 客户端明文 codec（与服务端 "json" codec 同名，protojson
// 透传），用于明文请求场景（none 允许 / 禁止）。
type plainClientCodec struct{}

func (plainClientCodec) Marshal(v any) ([]byte, error) {
	return enc.GetCodec(kratosprotojson.Name).Marshal(v)
}

func (plainClientCodec) Unmarshal(data []byte, v any) error {
	return enc.GetCodec(kratosprotojson.Name).Unmarshal(data, v)
}

func (plainClientCodec) Name() string { return "json" }

// TestGRPCEndToEndNoneAllowed 白名单含 none（默认）：明文调用成功，加密调用同样可用。
func TestGRPCEndToEndNoneAllowed(t *testing.T) {
	c := newTestCryptoGRPC(t, true, writeTestPrivateKey(t))
	addr := startTestGRPCServer(t, c)
	keyID, pub := cryptoPrimaryKey(t, c, ProtocolGRPC)

	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("创建连接失败: %v", err)
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 明文调用成功
	reply := new(pingv1.PingReply)
	if err := conn.Invoke(ctx, echoFullMethod,
		&pingv1.PingReply{Message: "grpc-plain-ok"}, reply,
		grpc.ForceCodec(plainClientCodec{})); err != nil {
		t.Fatalf("明文调用失败: %v", err)
	}
	if reply.GetMessage() != "echo:grpc-plain-ok" {
		t.Fatalf("明文响应不匹配: got %q", reply.GetMessage())
	}

	// 加密调用同样正常往返
	keys, err := crypto.NewKeyPair()
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}
	encReply := new(pingv1.PingReply)
	if err := conn.Invoke(ctx, echoFullMethod,
		&pingv1.PingReply{Message: "grpc-enc-ok"}, encReply,
		grpc.ForceCodec(envelopeClientCodec{keys: keys, pub: pub, keyID: keyID})); err != nil {
		t.Fatalf("加密调用失败: %v", err)
	}
	if encReply.GetMessage() != "echo:grpc-enc-ok" {
		t.Fatalf("加密响应不匹配: got %q", encReply.GetMessage())
	}
}

// TestGRPCEndToEndDisableNone 白名单不含 none：gRPC 明文调用拒绝（请求恒有
// 消息体），加密调用不受影响。
func TestGRPCEndToEndDisableNone(t *testing.T) {
	c := newTestCryptoCfg(t, &conf.Server_Crypto{
		Grpc: newTestProtocol(true, writeTestPrivateKey(t), []string{crypto.AlgorithmAESGCM}, nil),
	})
	addr := startTestGRPCServer(t, c)
	keyID, pub := cryptoPrimaryKey(t, c, ProtocolGRPC)

	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("创建连接失败: %v", err)
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 明文调用拒绝：拒绝发生在 transport 中间件层（codec 层打标记），kratos
	// 错误经 GRPCStatus 映射为 InvalidArgument（HTTP 侧为 400）
	err = conn.Invoke(ctx, echoFullMethod,
		&pingv1.PingReply{Message: "grpc-plain"}, new(pingv1.PingReply),
		grpc.ForceCodec(plainClientCodec{}))
	if err == nil {
		t.Fatal("禁用 none 后明文调用应失败")
	}
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("status code = %v, want InvalidArgument", status.Code(err))
	}

	// 加密调用不受影响
	keys, err := crypto.NewKeyPair()
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}
	reply := new(pingv1.PingReply)
	if err := conn.Invoke(ctx, echoFullMethod,
		&pingv1.PingReply{Message: "grpc-none-disabled"}, reply,
		grpc.ForceCodec(envelopeClientCodec{keys: keys, pub: pub, keyID: keyID})); err != nil {
		t.Fatalf("加密调用失败: %v", err)
	}
	if reply.GetMessage() != "echo:grpc-none-disabled" {
		t.Fatalf("加密响应不匹配: got %q", reply.GetMessage())
	}
}

// TestGRPCEndToEndPlaintextWhitelist 明文白名单强制明文：命中 operation 的明文
// 调用放行（禁 none），信封调用拒绝；响应保持明文。
func TestGRPCEndToEndPlaintextWhitelist(t *testing.T) {
	p := newTestProtocol(true, writeTestPrivateKey(t), []string{crypto.AlgorithmAESGCM}, nil)
	p.PlaintextWhitelist = []string{echoFullMethod}
	c := newTestCryptoCfg(t, &conf.Server_Crypto{Grpc: p})
	addr := startTestGRPCServer(t, c)
	keyID, pub := cryptoPrimaryKey(t, c, ProtocolGRPC)

	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("创建连接失败: %v", err)
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 明文调用放行且响应明文
	reply := new(pingv1.PingReply)
	if err := conn.Invoke(ctx, echoFullMethod,
		&pingv1.PingReply{Message: "grpc-plain-ok"}, reply,
		grpc.ForceCodec(plainClientCodec{})); err != nil {
		t.Fatalf("白名单明文调用失败: %v", err)
	}
	if reply.GetMessage() != "echo:grpc-plain-ok" {
		t.Fatalf("白名单明文响应不匹配: got %q", reply.GetMessage())
	}

	// 信封调用拒绝：中间件层 kratos 错误映射为 InvalidArgument
	keys, err := crypto.NewKeyPair()
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}
	err = conn.Invoke(ctx, echoFullMethod,
		&pingv1.PingReply{Message: "grpc-enc"}, new(pingv1.PingReply),
		grpc.ForceCodec(envelopeClientCodec{keys: keys, pub: pub, keyID: keyID}))
	if err == nil {
		t.Fatal("白名单 operation 上的信封调用应失败")
	}
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("status code = %v, want InvalidArgument", status.Code(err))
	}
}

func TestGRPCEndToEndEnvelope(t *testing.T) {
	c := newTestCryptoGRPC(t, true, writeTestPrivateKey(t))
	addr := startTestGRPCServer(t, c)
	keyID, pub := cryptoPrimaryKey(t, c, ProtocolGRPC)

	keys, err := crypto.NewKeyPair()
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("创建连接失败: %v", err)
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	reply := new(pingv1.PingReply)
	// 客户端加密信封请求 -> 服务端解密并回显 -> 服务端加密响应 -> 客户端解密
	err = conn.Invoke(ctx, echoFullMethod,
		&pingv1.PingReply{Message: "grpc-e2e"}, reply,
		grpc.ForceCodec(envelopeClientCodec{keys: keys, pub: pub, keyID: keyID}))
	if err != nil {
		t.Fatalf("加密往返调用失败: %v", err)
	}
	if reply.GetMessage() != "echo:grpc-e2e" {
		t.Fatalf("响应明文不匹配: got %q", reply.GetMessage())
	}
}

// rawClientCodec 直接透传预置报文的客户端 codec，用于发送篡改后的信封。
type rawClientCodec struct {
	data []byte
}

func (m rawClientCodec) Marshal(any) ([]byte, error) { return m.data, nil }

func (m rawClientCodec) Unmarshal([]byte, any) error {
	return status.Error(codes.Internal, "unreachable")
}

func (m rawClientCodec) Name() string { return "json" }

func TestGRPCEndToEndDecryptFailure(t *testing.T) {
	c := newTestCryptoGRPC(t, true, writeTestPrivateKey(t))
	addr := startTestGRPCServer(t, c)
	keyID, pub := cryptoPrimaryKey(t, c, ProtocolGRPC)

	keys, err := crypto.NewKeyPair()
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}
	env, err := crypto.NewRequestEnvelope([]byte(`{"message":"x"}`), keys, pub, keyID, crypto.AlgorithmRSAOAEP, crypto.AlgorithmAESGCM)
	if err != nil {
		t.Fatalf("构造信封失败: %v", err)
	}
	env.Signature = "invalid-signature"
	data, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("信封序列化失败: %v", err)
	}

	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("创建连接失败: %v", err)
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = conn.Invoke(ctx, echoFullMethod,
		&pingv1.PingReply{Message: "x"}, new(pingv1.PingReply),
		grpc.ForceCodec(rawClientCodec{data: data}))
	if err == nil {
		t.Fatal("签名非法应调用失败")
	}
	// gRPC 侧信封解密发生在 codec 层，grpc-go 会将 codec 错误统一映射为
	// Internal（HTTP 侧为 400 InvalidArgument），边界行为见此断言
	if status.Code(err) != codes.Internal {
		t.Errorf("status code = %v, want Internal", status.Code(err))
	}
}
