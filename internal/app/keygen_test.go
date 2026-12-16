package app

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"kratos_template/pkg/crypto"
)

// keygenFilenameRe keygen 文件名格式：算法名_200601021504_随机8位.pem。
var keygenFilenameRe = regexp.MustCompile(`^rsa-oaep-sha256_\d{12}_[a-z0-9]{8}\.pem$`)

func TestGenerateKeyFile(t *testing.T) {
	dir := t.TempDir()

	filename, keyID, err := generateKeyFile(crypto.AlgorithmRSAOAEP, dir, 2048)
	if err != nil {
		t.Fatalf("生成私钥文件失败: %v", err)
	}
	if !keygenFilenameRe.MatchString(filename) {
		t.Fatalf("文件名不符合格式: %q", filename)
	}
	if len(keyID) != 8 {
		t.Fatalf("key id 长度 = %d, want 8", len(keyID))
	}
	if keyID != filename[len(filename)-12:len(filename)-4] {
		t.Fatalf("文件名中的随机段与 key id 不一致: %q vs %q", filename, keyID)
	}

	// 文件可被协议层正确解析
	data, err := os.ReadFile(filepath.Join(dir, filename))
	if err != nil {
		t.Fatalf("读取私钥文件失败: %v", err)
	}
	priv, err := crypto.LoadPrivateKey(data)
	if err != nil {
		t.Fatalf("私钥解析失败: %v", err)
	}
	if priv.N.BitLen() != 2048 {
		t.Fatalf("私钥位数 = %d, want 2048", priv.N.BitLen())
	}
}

func TestGenerateKeyFileUnique(t *testing.T) {
	// 同分钟内连续生成：随机段保证文件名互不相同，且两个文件均存在
	dir := t.TempDir()
	name1, _, err := generateKeyFile(crypto.AlgorithmRSAOAEP, dir, 2048)
	if err != nil {
		t.Fatalf("第一次生成失败: %v", err)
	}
	name2, _, err := generateKeyFile(crypto.AlgorithmRSAOAEP, dir, 2048)
	if err != nil {
		t.Fatalf("第二次生成失败: %v", err)
	}
	if name1 == name2 {
		t.Fatalf("两次生成文件名相同: %q", name1)
	}
	for _, name := range []string{name1, name2} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("文件 %s 不存在: %v", name, err)
		}
	}
}

func TestGenerateKeyFileUnsupportedAlgorithm(t *testing.T) {
	if _, _, err := generateKeyFile("sm2", t.TempDir(), 2048); err == nil {
		t.Fatal("未实现算法的生成应报错")
	}
}

func TestSupportedAlgorithms(t *testing.T) {
	if !isSupportedAlgorithm(crypto.AlgorithmRSAOAEP) {
		t.Fatal("rsa-oaep-sha256 应在支持列表")
	}
	if isSupportedAlgorithm("sm2") {
		t.Fatal("sm2 尚未实现，不应在支持列表")
	}
}
