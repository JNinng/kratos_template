package app

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/AlecAivazis/survey/v2"
	"github.com/spf13/cobra"

	"kratos_template/pkg/crypto"
)

// supportedAlgorithms 代码中支持的私钥生成算法能力（pkg/crypto 能力清单，
// 不受配置启停影响）；后续新增算法（如 sm2，需引入国密库并扩展生成实现）
// 在 SupportedAsymmetricAlgorithms 追加即可进入交互选项。
var supportedAlgorithms = crypto.SupportedAsymmetricAlgorithms

// keygenFlags keygen 子命令参数。
var (
	keygenDir       string
	keygenBits      int
	keygenAlgorithm string
)

// keygenCmd 密钥生成子命令：交互勾选非对称算法（空格勾选、回车确认），
// 在指定目录（默认 certs）生成对应私钥 PEM 文件；文件名为
// 算法名_200601021504_随机8位.pem，随机 8 位同时作为建议的密钥 id；
// 保存前检查同名冲突，冲突时重新随机。
var keygenCmd = &cobra.Command{
	Use:   "keygen",
	Short: "选择非对称算法并生成私钥 PEM 文件",
	RunE: func(cmd *cobra.Command, args []string) error {
		selected, err := selectAlgorithms()
		if err != nil {
			return err
		}
		if len(selected) == 0 {
			return fmt.Errorf("未选择任何算法")
		}
		for _, algorithm := range selected {
			filename, keyID, err := generateKeyFile(algorithm, keygenDir, keygenBits)
			if err != nil {
				return err
			}
			path := filepath.ToSlash(filepath.Join(keygenDir, filename))
			fmt.Printf("已生成: %s\n建议配置片段（server.crypto.http.keys / grpc.keys）:\n  - id: %s\n    algorithm: %s\n    path: %s\n",
				path, keyID, algorithm, path)
		}
		return nil
	},
}

func init() {
	keygenCmd.Flags().StringVar(&keygenDir, "dir", "certs", "私钥输出目录（不存在时自动创建）")
	keygenCmd.Flags().IntVar(&keygenBits, "bits", 2048, "RSA 密钥位数")
	keygenCmd.Flags().StringVar(&keygenAlgorithm, "algorithm", "", "跳过交互，直接指定算法（须为代码支持的算法）")
	rootCmd.AddCommand(keygenCmd)
}

// selectAlgorithms 确定待生成算法列表：--algorithm 指定时跳过交互（须为
// 支持的算法），否则进入交互多选（上下移动、空格勾选、回车确认）。
func selectAlgorithms() ([]string, error) {
	if keygenAlgorithm != "" {
		if !isSupportedAlgorithm(keygenAlgorithm) {
			return nil, fmt.Errorf("算法 %q 不受支持，可选: %v", keygenAlgorithm, supportedAlgorithms)
		}
		return []string{keygenAlgorithm}, nil
	}
	var selected []string
	prompt := &survey.MultiSelect{
		Message: "选择要生成私钥的非对称算法（上下移动，空格勾选，回车确认）",
		Options: supportedAlgorithms,
	}
	if err := survey.AskOne(prompt, &selected); err != nil {
		return nil, fmt.Errorf("算法选择失败: %w", err)
	}
	return selected, nil
}

// isSupportedAlgorithm 判断算法是否在代码支持列表内。
func isSupportedAlgorithm(algorithm string) bool {
	return slices.Contains(supportedAlgorithms, algorithm)
}

// maxNameAttempts 文件名冲突重随机的次数上限。
const maxNameAttempts = 10

// generateKeyFile 生成 algorithm 对应的私钥 PEM 文件并写入 dir（不存在时
// 自动创建）；文件名为 算法名_200601021504_随机8位.pem，随机 8 位同时作为
// 建议的密钥 id；保存前检查同名冲突，冲突时重新随机（上限 maxNameAttempts）。
func generateKeyFile(algorithm, dir string, bits int) (filename, keyID string, err error) {
	// 当前仅实现 RSA 系算法的私钥生成；sm2 等引入国密库后按算法分流
	if algorithm != crypto.AlgorithmRSAOAEP {
		return "", "", fmt.Errorf("算法 %q 的私钥生成尚未实现", algorithm)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", "", fmt.Errorf("创建输出目录失败: %w", err)
	}
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return "", "", fmt.Errorf("生成 RSA 私钥失败: %w", err)
	}
	pemData := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(priv),
	})
	base := time.Now().Format("200601021504")
	for range maxNameAttempts {
		keyID = randID(8)
		filename = fmt.Sprintf("%s_%s_%s.pem", algorithm, base, keyID)
		path := filepath.Join(dir, filename)
		if _, statErr := os.Stat(path); statErr == nil {
			continue // 同名冲突：重新随机
		}
		if err := os.WriteFile(path, pemData, 0o600); err != nil {
			return "", "", fmt.Errorf("写入私钥文件失败: %w", err)
		}
		return filename, keyID, nil
	}
	return "", "", fmt.Errorf("文件名冲突超过 %d 次，生成失败", maxNameAttempts)
}

// randID 生成 n 位小写字母数字随机串（crypto/rand）。
func randID(n int) string {
	const charset = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	for i := range b {
		idx, err := rand.Int(rand.Reader, big.NewInt(int64(len(charset))))
		if err != nil {
			panic(fmt.Sprintf("生成随机串失败: %v", err))
		}
		b[i] = charset[idx.Int64()]
	}
	return string(b)
}
