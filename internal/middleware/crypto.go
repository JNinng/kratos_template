package middleware

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"slices"

	kerrors "github.com/go-kratos/kratos/v3/errors"
	"github.com/go-kratos/kratos/v3/middleware"
	"github.com/go-kratos/kratos/v3/transport"
	khttp "github.com/go-kratos/kratos/v3/transport/http"
	"go.uber.org/zap"
	"google.golang.org/genproto/googleapis/api/httpbody"
	grpcEncoding "google.golang.org/grpc/encoding"
	"google.golang.org/protobuf/proto"

	enc "github.com/go-kratos/kratos/v3/encoding"
	kratosprotojson "github.com/go-kratos/kratos/v3/encoding/protojson"

	"go_template/internal/conf"
	"go_template/internal/config"
	"go_template/internal/logger"
	"go_template/pkg/crypto"
)

// defaultReplayWindow 防重放窗口默认值。
const defaultReplayWindow = 300 * time.Second

// ephemeralKeyID 兜底临时密钥的 ID（密钥环为空或全部加载失败时使用）。
const ephemeralKeyID = "ephemeral"

// PlaygroundPathPrefix 加解密体验页路径前缀：体验页 API 为明文 JSON 调试工具，
// 经 server.crypto.http 的 plaintext_whitelist 默认条目（/playground/**）豁免
// 信封与明文门控（路由注册见 server/playground.go）。
const PlaygroundPathPrefix = "/playground"

// cryptoState 单链路编译后的加解密状态：原始配置快照（proto.Equal 判变）+
// 密钥环与算法白名单，经 atomic.Pointer 原子替换实现热更新，请求路径无锁读取。
// HTTP 与 gRPC 各持一份完全独立的状态（各自密钥环与算法白名单）。
type cryptoState struct {
	conf          *conf.Server_Crypto_Protocol
	keys          *crypto.KeyRing     // 密钥环：主密钥签发公钥，其余仅解密（轮换）
	pubKeys       []PublicKeyInfo     // 公钥分发接口数据源（与密钥环一致）
	symAlgs       map[string]struct{} // 允许的对称算法白名单
	asymAlgs      map[string]struct{} // 允许的非对称算法白名单
	plainExact    map[string]struct{} // 明文白名单精确匹配条目
	plainPrefixes []string            // 明文白名单前缀条目（/** 后缀编译而来）
	window        time.Duration       // 时间戳防重放窗口
}

// usable 组件是否可加解密：启用且密钥环可用。
func (s *cryptoState) usable() bool {
	return s.conf.GetEnabled() && s.keys.Len() > 0
}

// allowPlain 判断路径/operation 是否命中明文白名单：先精确 O(1)，再前缀扫描；
// 前缀命中要求完全等于前缀或位于前缀的 / 子路径下（与 auth 白名单规则一致）。
func (s *cryptoState) allowPlain(path string) bool {
	if path == "" {
		return false
	}
	if _, ok := s.plainExact[path]; ok {
		return true
	}
	for _, p := range s.plainPrefixes {
		if path == p || strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	return false
}

// allowSym 判断对称算法是否在白名单内。
func (s *cryptoState) allowSym(algorithm string) bool {
	_, ok := s.symAlgs[algorithm]
	return ok
}

// allowAsym 判断非对称算法是否在白名单内。
func (s *cryptoState) allowAsym(algorithm string) bool {
	_, ok := s.asymAlgs[algorithm]
	return ok
}

// PublicKeyInfo 公钥信息（公钥分发接口数据源）。
type PublicKeyInfo struct {
	KeyID     string // 密钥 ID（客户端信封 key_id 选钥依据）
	PEM       string // PEM（PKIX）公钥
	Algorithm string // 配对的非对称算法（客户端信封 key_algorithm 声明依据）
	Primary   bool   // 是否主密钥
}

// Crypto 加解密组件：HTTP 链路为 v2 header 信封（信封材料位于请求
// X-Envelope-* header，body 只留数据密文或为空，禁用 none 后含 GET 在内的
// 所有请求必须携带有效信封），gRPC 请求与全部响应为 body JSON 信封；密钥由
// 客户端每次请求随机生成（kD 解请求体 / kE 加密响应体），经 RSA 公钥分发与
// HMAC 验签 + AES-256-GCM 解密完成协商。HTTP 与 gRPC 共用同一实例，但两条
// 链路完全独立配置（各自密钥环与算法白名单，如 HTTP 开加密、gRPC 内网
// 走 TLS 不开）。支持多对 RSA 密钥轮换（主密钥签发、旧密钥解密）与对称/非对称
// 算法白名单动态启停（如禁用 none = 禁用明文）。
//
// kratos 的 transport middleware 收到的 req 已完成解码（HTTP 生成 handler 先
// Bind 再进中间件链；gRPC 在 grpc-go codec 层完成 Unmarshal），报文级加解密
// 须挂在编码钩子层：
//   - HTTP：body 解码钩子（RequestDecoder，ctx.Bind 路径）与查询参数解码钩子
//     （QueryDecoder，ctx.BindQuery 路径，GET 无 body 请求由此验证信封）、
//     ResponseEncoder / ErrorEncoder；v2 信封判定基于 X-Envelope-* header
//   - gRPC：构造时注册自定义 codec 覆盖默认 "json" codec（信封自包含于 body，
//     不依赖 metadata），响应加密的密钥经「req 指针 -> 中间件 -> reply 指针」
//     的 stash 通道传递（codec 接口无上下文，指针寻址是唯一按请求传递通道）
type Crypto struct {
	httpState atomic.Pointer[cryptoState] // HTTP 链路独立状态
	grpcState atomic.Pointer[cryptoState] // gRPC 链路独立状态
	keys      sync.Map                    // 密钥 stash：key 为请求/响应消息指针，value 为 *crypto.KeyPair
	plain     sync.Map                    // gRPC 明文标记 stash：key 为请求消息指针，value 为 struct{}{}
}

// NewCrypto 创建加解密组件（wire provider）：先以当前配置初始生效（http/grpc
// 子节各自独立编译），再按消费者标准模式订阅 server 配置节热更新；随后注册
// gRPC 自定义 codec（运行期注册，确定性地覆盖 kratos 默认 "json" codec）。
func NewCrypto(m *config.Manager) *Crypto {
	c := &Crypto{}
	c.apply(m.Get().GetServer().GetCrypto())
	m.Subscribe("server", func(bc *conf.Bootstrap) {
		c.apply(bc.GetServer().GetCrypto())
	})
	grpcEncoding.RegisterCodec(grpcCodec{c: c})
	return c
}

// apply 应用加解密配置：http/grpc 子节各自独立编译（互不影响，构建失败保留
// 该链路旧实例），任一子节变化时原子替换。
func (c *Crypto) apply(cfg *conf.Server_Crypto) {
	applyProtocol(&c.httpState, ProtocolHTTP, cfg.GetHttp())
	applyProtocol(&c.grpcState, ProtocolGRPC, cfg.GetGrpc())
}

// applyProtocol 编译单链路配置：配置快照未变化时跳过；变化时重建密钥环与
// 算法白名单并原子替换。
func applyProtocol(state *atomic.Pointer[cryptoState], protocol string, cfg *conf.Server_Crypto_Protocol) {
	if cur := state.Load(); cur != nil && proto.Equal(cur.conf, cfg) {
		return
	}
	s := &cryptoState{conf: cfg}
	s.window = cfg.GetReplayWindow().AsDuration()
	if s.window <= 0 {
		s.window = defaultReplayWindow
	}
	s.symAlgs = compileAlgorithms(cfg.GetAlgorithms(),
		crypto.AlgorithmAESGCM, crypto.AlgorithmNone)
	s.asymAlgs = compileAlgorithms(cfg.GetAsymmetricAlgorithms(),
		crypto.AlgorithmRSAOAEP)
	s.plainExact, s.plainPrefixes = compileWhitelist(cfg.GetPlaintextWhitelist())
	s.keys, s.pubKeys = buildKeyRing(protocol, cfg)
	state.Store(s)
}

// compileAlgorithms 编译算法白名单：配置为空时使用传入的内置默认；
// 显式配置的算法原样收录（未实现的算法仅影响门控判定，白名单含之亦无法解密）。
func compileAlgorithms(configured []string, defaults ...string) map[string]struct{} {
	set := make(map[string]struct{})
	if len(configured) == 0 {
		for _, a := range defaults {
			set[a] = struct{}{}
		}
		return set
	}
	for _, a := range configured {
		if a == "" {
			continue
		}
		set[a] = struct{}{}
	}
	return set
}

// compileWhitelist 编译明文白名单：以 /** 结尾的条目转为前缀匹配（"/**" 编译为
// 空前缀，命中一切路径），其余入精确 map；空串条目为无效配置，编译时丢弃。
// 规则与 auth 白名单一致（HTTP 填请求路径，gRPC 填 operation）。
func compileWhitelist(entries []string) (map[string]struct{}, []string) {
	exact := make(map[string]struct{})
	var prefixes []string
	for _, p := range entries {
		if p == "" {
			continue
		}
		if before, ok := strings.CutSuffix(p, "/**"); ok {
			prefixes = append(prefixes, before)
		} else {
			exact[p] = struct{}{}
		}
	}
	return exact, prefixes
}

// buildKeyRing 按单链路配置构建密钥环：逐条加载（path 优先于 pem 内联），
// 条目 algorithm 与私钥配对（缺省 rsa-oaep-sha256）；id 为空、重复或加载失败
// 的条目跳过并告警；主密钥取列表中第一个加载成功的条目；全部失败时回退启动
// 随机临时密钥（ID ephemeral，重启更换）。protocol 为链路标识
// （ProtocolHTTP / ProtocolGRPC），随日志输出以便区分两条独立密钥环。
func buildKeyRing(protocol string, cfg *conf.Server_Crypto_Protocol) (*crypto.KeyRing, []PublicKeyInfo) {
	items := make(map[string]*crypto.KeyItem)
	var infos []PublicKeyInfo
	for _, k := range cfg.GetKeys() {
		id := k.GetId()
		if id == "" {
			logger.Warn("crypto_key_entry_skipped", zap.String("protocol", protocol), zap.String("reason", "keys 条目缺少 id"))
			continue
		}
		if _, ok := items[id]; ok {
			logger.Warn("crypto_key_entry_skipped", zap.String("protocol", protocol), zap.String("id", id), zap.String("reason", "密钥 ID 重复"))
			continue
		}
		priv := loadKeyEntry(protocol, k)
		if priv == nil {
			continue
		}
		// 算法与私钥配对：缺省 rsa-oaep-sha256；非 RSA 系算法的私钥无法加载
		// （loadKeyEntry 跳过），配对机制为后续国密等算法预留
		algorithm := k.GetAlgorithm()
		if algorithm == "" {
			algorithm = crypto.AlgorithmRSAOAEP
		}
		pemData, err := crypto.MarshalPublicKeyPEM(&priv.PublicKey)
		if err != nil {
			logger.Error("crypto_export_public_key", zap.String("protocol", protocol), zap.String("id", id), zap.Error(err))
			continue
		}
		items[id] = &crypto.KeyItem{Algorithm: algorithm, Priv: priv}
		infos = append(infos, PublicKeyInfo{KeyID: id, PEM: string(pemData), Algorithm: algorithm})
	}
	if len(items) == 0 {
		priv, err := crypto.GenerateRSAKey(2048)
		if err != nil {
			logger.Error("crypto_generate_fallback_key", zap.String("protocol", protocol), zap.Error(err))
			return nil, nil
		}
		pemData, err := crypto.MarshalPublicKeyPEM(&priv.PublicKey)
		if err != nil {
			logger.Error("crypto_export_public_key", zap.String("protocol", protocol), zap.Error(err))
			return nil, nil
		}
		logger.Warn("crypto_ephemeral_key",
			zap.String("protocol", protocol),
			zap.String("reason", "密钥环为空或全部加载失败，使用启动随机生成的临时密钥（重启后更换）"),
			zap.String("id", ephemeralKeyID))
		items[ephemeralKeyID] = &crypto.KeyItem{Algorithm: crypto.AlgorithmRSAOAEP, Priv: priv}
		infos = []PublicKeyInfo{{KeyID: ephemeralKeyID, PEM: string(pemData), Algorithm: crypto.AlgorithmRSAOAEP}}
	}
	ring, err := crypto.NewKeyRing(infos[0].KeyID, items)
	if err != nil {
		logger.Error("crypto_build_key_ring", zap.String("protocol", protocol), zap.Error(err))
		return nil, nil
	}
	infos[0].Primary = true
	return ring, infos
}

// loadKeyEntry 加载单个密钥条目：path 文件优先，为空时用 pem 内联值，
// 两者皆空或解析失败的条目返回 nil。
func loadKeyEntry(protocol string, k *conf.Server_Crypto_Key) *rsa.PrivateKey {
	var data []byte
	if k.GetPath() != "" {
		raw, err := os.ReadFile(k.GetPath())
		if err != nil {
			logger.Error("crypto_load_private_key", zap.String("protocol", protocol), zap.String("id", k.GetId()), zap.String("path", k.GetPath()), zap.Error(err))
			return nil
		}
		data = raw
	} else if k.GetPem() != "" {
		data = []byte(k.GetPem())
	} else {
		logger.Warn("crypto_key_entry_skipped", zap.String("protocol", protocol), zap.String("id", k.GetId()), zap.String("reason", "path 与 pem 均为空"))
		return nil
	}
	priv, err := crypto.LoadPrivateKey(data)
	if err != nil {
		logger.Error("crypto_load_private_key", zap.String("protocol", protocol), zap.String("id", k.GetId()), zap.Error(err))
		return nil
	}
	return priv
}

// 链路标识（HTTP 与 gRPC 加解密完全独立，公钥按链路分发）。
const (
	ProtocolHTTP = "http"
	ProtocolGRPC = "grpc"
)

// PublicKeys 返回指定链路（ProtocolHTTP / ProtocolGRPC）密钥环的全部公钥
// （主密钥 Primary 为 true），供公钥分发接口与体验页。
func (c *Crypto) PublicKeys(protocol string) []PublicKeyInfo {
	return c.protocolState(protocol).pubKeys
}

// protocolState 按链路取编译状态。
func (c *Crypto) protocolState(protocol string) *cryptoState {
	if protocol == ProtocolGRPC {
		return c.grpcState.Load()
	}
	return c.httpState.Load()
}

// storeKeys 将一次请求解出的密钥挂在消息指针上（HTTP 为 *http.Request，
// gRPC 为解码后的请求消息），供响应侧编码器取用。
func (c *Crypto) storeKeys(key, keys any) {
	c.keys.Store(key, keys)
}

// takeKeys 取走挂在 key 指针上的密钥（读取即清理）。
func (c *Crypto) takeKeys(key any) *crypto.KeyPair {
	if v, ok := c.keys.LoadAndDelete(key); ok {
		if keys, ok := v.(*crypto.KeyPair); ok {
			return keys
		}
	}
	return nil
}

// markPlain 标记 gRPC 明文请求（codec 层检测到非信封报文时调用）：gRPC codec
// 接口拿不到 operation，明文门控与白名单判定移至 Middleware（有 ctx 可取 operation）。
func (c *Crypto) markPlain(v any) {
	c.plain.Store(v, struct{}{})
}

// takePlain 取走明文标记（读取即清理），返回是否命中。
func (c *Crypto) takePlain(v any) bool {
	_, ok := c.plain.LoadAndDelete(v)
	return ok
}

// openEnvelope 按策略门控后解 gRPC body 信封（v1 形态，gRPC 链路沿用）：
// 对称/非对称算法白名单校验，随后走协议验证（时间戳 → key_id 选钥 → RSA 解
// 密钥 → HMAC 验签 → AES-GCM 解密）。
func openEnvelope(s *cryptoState, env *crypto.Envelope) ([]byte, *crypto.KeyPair, error) {
	if !s.allowSym(env.Algorithm) {
		return nil, nil, fmt.Errorf("对称算法 %q 已禁用", env.Algorithm)
	}
	if env.KeyAlgorithm == "" {
		return nil, nil, fmt.Errorf("非对称算法未声明")
	}
	if !s.allowAsym(env.KeyAlgorithm) {
		return nil, nil, fmt.Errorf("非对称算法 %q 已禁用", env.KeyAlgorithm)
	}
	return crypto.OpenRequestEnvelope(env, s.keys, s.window)
}

// openHeaderEnvelope 按策略门控后解 HTTP v2 header 信封：对称算法（含 none
// 的已验签明文形态）/非对称算法白名单校验先行（与 gRPC 侧划分同构：白名单
// 在 middleware、协议验证在 pkg/crypto），随后走协议验证（时间戳 → key_id
// 选钥算法配对 → RSA 解密钥 → HMAC 验签（签名串按 method|path|query|iv|
// timestamp|payload_hash 实际请求要素重建）→ AES-GCM 解密）。
func openHeaderEnvelope(s *cryptoState, r *http.Request, payload []byte) ([]byte, *crypto.KeyPair, error) {
	algorithm := r.Header.Get(crypto.HeaderAlgorithm)
	if !s.allowSym(algorithm) {
		return nil, nil, fmt.Errorf("对称算法 %q 已禁用", algorithm)
	}
	keyAlgorithm := r.Header.Get(crypto.HeaderKeyAlgorithm)
	if keyAlgorithm == "" {
		return nil, nil, fmt.Errorf("非对称算法未声明")
	}
	if !s.allowAsym(keyAlgorithm) {
		return nil, nil, fmt.Errorf("非对称算法 %q 已禁用", keyAlgorithm)
	}
	return crypto.OpenHeaderEnvelope(r.Method, r.URL.Path, r.URL.RawQuery, payload, r.Header, s.keys, s.window)
}

// decodeRequest HTTP 请求解码共用管道（body 解码钩子与查询参数解码钩子共用）：
//
//	读原始 body → 判定信封/明文（存在任一 X-Envelope-* header 即信封请求）：
//	├─ 信封请求（POST/GET 通用）
//	│    时间戳防重放 → 对称/非对称白名单 → key_id 选钥算法配对 → RSA 解密钥
//	│    → HMAC 验签（method|path|query|iv|timestamp|payload_hash）→ AES-GCM 解密
//	│    （none 为已验签明文形态，body 为空即明文为空）→ 密钥挂 *http.Request stash
//	└─ 明文请求（含无 body 的 GET）
//	     ├─ plaintext_whitelist 命中路径：放行（强制明文）
//	     └─ 未命中：none 在对称白名单内才放行（禁 none 后 POST/GET 一律拒绝）
//
// 信封请求命中明文白名单时拒绝（白名单路径强制明文、不接受加密请求）。
func (c *Crypto) decodeRequest(defaultDecode khttp.DecodeRequestFunc) khttp.DecodeRequestFunc {
	return func(r *http.Request, v any) error {
		s := c.httpState.Load()
		if !s.usable() {
			return defaultDecode(r, v)
		}
		data, err := io.ReadAll(r.Body)
		if err != nil {
			return kerrors.BadRequest("CRYPTO", "读取请求体失败")
		}
		// 默认解码器按缓冲区重读 body，保持该约定供后续钩子复用
		r.Body = io.NopCloser(bytes.NewReader(data))
		if !crypto.HasEnvelopeHeader(r.Header) {
			// 明文请求：白名单条目放行，其余受 none 门控（禁 none 后无信封
			// header 的 POST/GET 一律拒绝，口子闭合点）
			if !s.allowPlain(r.URL.Path) && !s.allowSym(crypto.AlgorithmNone) {
				logger.Warn("http_plain_request_rejected",
					zap.String("method", r.Method), zap.String("path", r.URL.Path), zap.String("reason", "明文算法已禁用"))
				return kerrors.BadRequest("CRYPTO", "明文请求已禁用")
			}
			return defaultDecode(r, v)
		}
		// 信封请求：白名单路径强制明文，不接受加密请求
		if s.allowPlain(r.URL.Path) {
			logger.Warn("http_envelope_request_rejected",
				zap.String("method", r.Method), zap.String("path", r.URL.Path), zap.String("reason", "命中明文白名单，不接受加密请求"))
			return kerrors.BadRequest("CRYPTO", "该路径已配置明文白名单，不接受加密请求")
		}
		plain, keys, err := openHeaderEnvelope(s, r, data)
		if err != nil {
			logger.Warn("http_request_decrypt_failed",
				zap.String("method", r.Method), zap.String("path", r.URL.Path), zap.String("reason", err.Error()))
			return kerrors.BadRequest("CRYPTO", "请求解密失败")
		}
		c.storeKeys(r, keys)
		r.Body = io.NopCloser(bytes.NewReader(plain))
		return defaultDecode(r, v)
	}
}

// RequestDecoder 返回 HTTP 请求体解码钩子（ctx.Bind 路径，POST 等携带 body
// 的请求）：请求携带 X-Envelope-* header（v2 信封，材料进 header、body 只留
// 密文）时按策略门控并解出明文后走默认解码；明文报文受 none 白名单门控
// （禁用 none = 禁用明文）。
func (c *Crypto) RequestDecoder() khttp.DecodeRequestFunc {
	return c.decodeRequest(khttp.DefaultRequestDecoder)
}

// QueryDecoder 返回 HTTP 查询参数解码钩子（ctx.BindQuery 路径）：kratos 将
// query 绑定与 body 绑定拆为两个钩子，GET 等无 body 请求的生成代码走
// BindQuery，信封验证与明文门控必须在两条路径同样生效（禁用 none 后无信封
// GET 拒绝的口子闭合点），验证管道与 body 解码钩子完全一致。
func (c *Crypto) QueryDecoder() khttp.DecodeRequestFunc {
	return c.decodeRequest(khttp.DefaultRequestQuery)
}

// ResponseEncoder 返回 HTTP 响应编码钩子：请求携带信封（有可用密钥）时将
// 默认编码结果封装为响应信封；明文请求保持原始行为（含 Redirect 与二进制
// HttpBody 响应，两者不做信封封装）。
func (c *Crypto) ResponseEncoder() khttp.EncodeResponseFunc {
	return func(w http.ResponseWriter, r *http.Request, reply any) error {
		keys := c.takeKeys(r)
		s := c.httpState.Load()
		if !s.usable() || keys == nil {
			return khttp.DefaultResponseEncoder(w, r, reply)
		}
		if _, ok := reply.(khttp.Redirector); ok {
			return khttp.DefaultResponseEncoder(w, r, reply)
		}
		if _, ok := reply.(*httpbody.HttpBody); ok {
			return khttp.DefaultResponseEncoder(w, r, reply)
		}
		out, err := sealReply(r, reply, keys)
		if err != nil {
			return err
		}
		w.Header().Set("Content-Type", "application/json")
		_, err = w.Write(out)
		return err
	}
}

// ErrorEncoder 返回 HTTP 错误编码钩子：错误响应与成功响应同样封装为信封，
// 避免明文错误报文泄露信息；无可用密钥（明文请求）时保持原始行为。
func (c *Crypto) ErrorEncoder() khttp.EncodeErrorFunc {
	return func(w http.ResponseWriter, r *http.Request, err error) {
		keys := c.takeKeys(r)
		s := c.httpState.Load()
		if !s.usable() || keys == nil {
			khttp.DefaultErrorEncoder(w, r, err)
			return
		}
		se := kerrors.FromError(err)
		out, encErr := sealReply(r, se, keys)
		if encErr != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(int(se.Code))
		_, _ = w.Write(out)
	}
}

// sealReply 用请求解出的 kE 加密响应：默认编码结果封装为响应信封并序列化。
func sealReply(r *http.Request, reply any, keys *crypto.KeyPair) ([]byte, error) {
	codec, _ := khttp.CodecForRequest(r, "Accept")
	data, err := codec.Marshal(reply)
	if err != nil {
		return nil, err
	}
	env, err := crypto.SealResponseEnvelope(data, keys)
	if err != nil {
		return nil, err
	}
	return json.Marshal(env)
}

// Middleware 返回 gRPC transport 中间件：codec 层拿不到 operation，明文门控
// 与明文白名单判定在此完成——codec 检测到明文报文时在请求消息指针上打标记，
// 此处按 operation 判定白名单后放行或拒绝（禁 none 时非白名单明文拒绝）；
// 白名单 operation 上的加密信封请求（codec 已解出密钥挂在 req 指针上）同样
// 拒绝（强制明文）。请求密钥随后转移到响应消息指针，供 codec Marshal 消费后
// 清理。HTTP 侧密钥挂在 *http.Request 指针上，本中间件查询必然未命中，无副作用。
func (c *Crypto) Middleware() middleware.Middleware {
	return func(handler middleware.Handler) middleware.Handler {
		return func(ctx context.Context, req any) (any, error) {
			s := c.grpcState.Load()
			if op, ok := transport.FromServerContext(ctx); ok && s.allowPlain(op.Operation()) {
				if keys := c.takeKeys(req); keys != nil {
					logger.Warn("grpc_envelope_request_rejected",
						zap.String("operation", op.Operation()), zap.String("reason", "命中明文白名单，不接受加密请求"))
					return nil, kerrors.BadRequest("CRYPTO", "该 operation 已配置明文白名单，不接受加密请求")
				}
				if c.takePlain(req) {
					return handler(ctx, req)
				}
			}
			if c.takePlain(req) && !s.allowSym(crypto.AlgorithmNone) {
				logger.Warn("grpc_plain_request_rejected", zap.String("reason", "明文算法已禁用"))
				return nil, kerrors.BadRequest("CRYPTO", "明文请求已禁用")
			}
			reply, err := handler(ctx, req)
			if keys := c.takeKeys(req); keys != nil {
				if err == nil && reply != nil {
					c.storeKeys(reply, keys)
				}
			}
			return reply, err
		}
	}
}

// grpcCodec 覆盖 kratos 默认 gRPC codec（同名 "json"）：请求为加密信封时
// 门控并解密后再反序列化，响应需要加密时输出响应信封；其余报文与默认行为
// 一致（明文报文打标记后交 Middleware 门控，gRPC 请求恒有消息体）。
type grpcCodec struct {
	c *Crypto
}

// Marshal 响应编码：消息指针上挂有请求解出的密钥（经 Middleware 转移）时
// 输出加密信封，否则走默认 protojson 编码。
func (m grpcCodec) Marshal(v any) ([]byte, error) {
	if keys := m.c.takeKeys(v); keys != nil {
		data, err := defaultGRPCMarshal(v)
		if err != nil {
			return nil, err
		}
		env, err := crypto.SealResponseEnvelope(data, keys)
		if err != nil {
			return nil, err
		}
		return json.Marshal(env)
	}
	return defaultGRPCMarshal(v)
}

// Unmarshal 请求解码：报文为加密信封时按策略门控并解出明文后反序列化，解出
// 的密钥挂在目标消息指针上（该指针随后作为 req 进入中间件链）；明文报文打
// 明文标记后按默认解码，门控（none 白名单 + 明文白名单）由 Middleware 按
// operation 判定。
func (m grpcCodec) Unmarshal(data []byte, v any) error {
	s := m.c.grpcState.Load()
	if !s.usable() {
		return enc.GetCodec(kratosprotojson.Name).Unmarshal(data, v)
	}
	if !crypto.IsEnvelope(data) {
		m.c.markPlain(v)
		return enc.GetCodec(kratosprotojson.Name).Unmarshal(data, v)
	}
	var env crypto.Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return kerrors.BadRequest("CRYPTO", "请求信封格式非法")
	}
	plain, keys, err := openEnvelope(s, &env)
	if err != nil {
		logger.Warn("grpc_request_decrypt_failed", zap.String("reason", err.Error()))
		return kerrors.BadRequest("CRYPTO", "请求解密失败")
	}
	m.c.storeKeys(v, keys)
	return enc.GetCodec(kratosprotojson.Name).Unmarshal(plain, v)
}

// Name codec 名称与 kratos 默认一致（"json"），保证注册覆盖生效。
func (m grpcCodec) Name() string { return "json" }

// defaultGRPCMarshal 默认 gRPC 编码：与 kratos 默认 codec 相同，委托 kratos
// encoding 的 protojson 实现（kratos gRPC 报文本为 protojson 编码）。
func defaultGRPCMarshal(v any) ([]byte, error) {
	return enc.GetCodec(kratosprotojson.Name).Marshal(v)
}

// ---------- 加解密体验页（Playground） ----------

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
	RequestHeaders   map[string]string `json:"request_headers"`   // 请求 header 信封键值集（v2：材料进 header，body 只留密文/空）
	ResponseEnvelope string            `json:"response_envelope"` // 响应信封 JSON（响应侧仍为 body 信封）
	Verified         bool              `json:"verified"`
	Error            string            `json:"error,omitempty"`
}

// 信封模拟的演示请求要素：v2 签名串含 method|path|query 请求要素，模拟以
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
