// 脚手架：把本模板复制为同级目录的新项目，并替换全部占位符（make new）。
//
// 用法：
//
//	go run ./tools/scaffold -name my_project
//	make new NAME=my_project        # 等价写法
//
// 命名规则（README「脚手架」一节所指的规则全文）。
// 输入 NAME 支持两种形态，正则 ^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*$：
//   - 纯名字（my_project）
//   - 模块路径（example.com/my_project），各段以 / 分隔，目标目录名取最后一段
//
// 由 NAME 派生三类占位符值（与模板中的占位符一一对应，替换顺序先长后短）：
//   - 完整项目名 = NAME 最后一段原样：目标目录名、二进制名、配置文件名、systemd 服务与
//     运行用户、容器名、app.name、日志路径、README 标题（替换 kratos_template_name）
//   - 归一化短名 = NAME 原样：Go module 名、全部 import 路径、ldflags、proto go_package
//     （替换 kratos_template）；多段模块路径含全部段，单段时与完整项目名同形。
//     模块路径大小写敏感，保持用户书写形态不做程序性改写
//   - 环境变量前缀 = 完整项目名转大写，'.' 与 '-' 归一为 '_'（如 my-app -> MY_APP）
//     （替换 KRATOS_TEMPLATE，即 internal/config 的 EnvPrefix）
//
// 包名净化：完整项目名含 '.'、'-' 或大写时不是合法的 Java 包段 / proto package 段，
// 以「小写、'.' 与 '-' 归一为 '_'」的净名替换「<完整项目名>.api」前缀（覆盖 conf.proto
// 的 package 与各 proto 的 java_package）；净名与完整项目名相同时此步为空操作。
// 建议完整项目名直接使用小写字母、数字、下划线，使全部派生名一致、生成后零手工调整。
// 与模板占位符冲突的项目名（含 kratos_template 字样）直接拒绝。
//
// 复制范围：模板根目录全部文件；跳过 .git、IDE 目录、运行期/构建产物（logs/data/dist/
// bin、*.exe、根目录构建二进制 kratos_template_name、TODO.md）与模板自举工具目录
// tools/——生成项目不携带脚手架，其 Makefile 的 new 目标与 README 的脚手架章节、目录
// 树条目由 stripTemplateOnly 一并剔除（标记漂移时空操作）。NUL 字节判定的二进制文件
// （如 certs/*.pem）原样复制不参与替换；文本替换覆盖 .proto 与 Makefile 等全部源类
// 文件；文件权限（如 server.sh 的可执行位）原样保留。
//
// 生成后须在新项目里执行 make init（首次安装 buf/wire）与 make all：pb.go 描述符字节
// 串含长度前缀，文本替换后长度失配，须从 proto 重新生成后方可编译运行。
package main

import (
	"bytes"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// nameRe 项目名合法性：仅字母、数字、点、下划线、连字符；模块路径各段以 / 分隔。
var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*$`)

// names 占位符派生值集合。
type names struct {
	Module    string // kratos_template → 归一化短名（Go module 路径）
	Project   string // kratos_template_name → 完整项目名（末段）
	EnvPrefix string // KRATOS_TEMPLATE → 环境变量前缀
	PkgSeg    string // Java/proto 包段净名（干净名时与 Project 相同）
}

// deriveNames 由项目名派生全部占位符值。
func deriveNames(name string) (names, error) {
	if !nameRe.MatchString(name) {
		return names{}, fmt.Errorf("项目名不合法: %s（仅允许字母数字 . _ -，模块路径各段以 / 分隔）", name)
	}
	project := name[strings.LastIndex(name, "/")+1:]
	// 净名复用前缀的分隔符归一规则，再转小写
	pkgSeg := strings.ToLower(envPrefixOf(project))
	if strings.Contains(name, "kratos_template") || strings.Contains(pkgSeg, "kratos_template") {
		return names{}, fmt.Errorf("项目名与模板占位符冲突: %s", name)
	}
	return names{
		Module:    name,
		Project:   project,
		EnvPrefix: envPrefixOf(project),
		PkgSeg:    pkgSeg,
	}, nil
}

// envPrefixOf 环境变量前缀：大写并把 '.'/'-' 归一为 '_'。
func envPrefixOf(project string) string {
	return strings.ToUpper(strings.NewReplacer(".", "_", "-", "_").Replace(project))
}

// applyTokens 按顺序替换全部占位符：先长后短，避免短占位符误伤长占位符。
func applyTokens(s string, n names) string {
	s = strings.ReplaceAll(s, "kratos_template_name", n.Project)
	if n.PkgSeg != n.Project {
		// 净名替换 .api 前缀（conf.proto 的 package 与 java_package 的 com.<名>.api）
		s = strings.ReplaceAll(s, n.Project+".api", n.PkgSeg+".api")
	}
	s = strings.ReplaceAll(s, "kratos_template", n.Module)
	s = strings.ReplaceAll(s, "KRATOS_TEMPLATE", n.EnvPrefix)
	return s
}

// 模板自举内容块标记：tools/ 不随复制，生成项目里对脚手架的引用一并剔除。
// 以精确子串匹配，标记漂移时 Replace 为空操作，容忍模板结构演进。
const (
	readmeScaffoldHead = "## 脚手架：生成新项目"
	readmeTreeEntry    = "├── tools/scaffold"
	readmeMakefileDesc = "（make api / config / all / run / new）"
)

// makefileNewLines Makefile 的 new 目标块；匹配时按文件实际 EOL 拼接
// （工作区文本文件可能是 CRLF，见 .gitattributes）。
var makefileNewLines = []string{
	".PHONY: new",
	"# scaffold new project from this template (args: make new NAME=my_project)",
	"new:",
	"\tgo run ./tools/scaffold -name $(NAME)",
}

// stripTemplateOnly 剔除文本中仅模板自身需要的内容块（tools/ 自举工具的引用）：
//   - Makefile：new 目标
//   - README.md：目录树 tools/scaffold 条目、Makefile 条目描述中的 make new、
//     「脚手架：生成新项目」整节（至下一节标题或文件尾）
//
// 其余文件原样返回。
func stripTemplateOnly(name, content string) string {
	switch strings.ToLower(name) {
	case "makefile":
		eol := "\n"
		if strings.Contains(content, "\r\n") {
			eol = "\r\n"
		}
		block := strings.Join(makefileNewLines, eol) + eol + eol
		return strings.Replace(content, block, "", 1)
	case "readme.md":
		// 目录树条目整行移除
		if idx := strings.Index(content, readmeTreeEntry); idx != -1 {
			if end := strings.Index(content[idx:], "\n"); end != -1 {
				content = content[:idx] + content[idx+end+1:]
			}
		}
		content = strings.Replace(content, readmeMakefileDesc, "（make api / config / all / run）", 1)
		// 脚手架整节移除：起于节标题，止于下一节标题或文件尾
		start := strings.Index(content, readmeScaffoldHead)
		if start == -1 {
			return content
		}
		rest := content[start:]
		end := strings.Index(rest, "\n## ")
		if end == -1 {
			// 节在文件尾：移除后保留单个结尾换行
			return strings.TrimRight(content[:start], "\n") + "\n"
		}
		return content[:start] + rest[end+1:]
	}
	return content
}

// textExts 参与文本替换的扩展名。
var textExts = map[string]bool{
	".go": true, ".proto": true, ".mod": true, ".sum": true,
	".yaml": true, ".yml": true, ".json": true, ".md": true, ".txt": true,
	".cmd": true, ".bat": true, ".ps1": true, ".sh": true,
}

// textNames 参与文本替换的特定文件名（无扩展名约定）。
var textNames = map[string]bool{
	"makefile": true, "dockerfile": true, ".gitignore": true, ".gitattributes": true,
}

// skipDirs 跳过的目录：版本库、IDE 配置、运行期/构建产物与模板自举工具。
var skipDirs = map[string]bool{
	".git": true, ".idea": true, ".vscode": true, "tools": true,
	"logs": true, "data": true, "dist": true, "bin": true, "node_modules": true,
}

// isSkippedFile 跳过的文件：会话临时记忆与本地构建产物（二进制名为模板占位符名）。
func isSkippedFile(base string) bool {
	return base == "TODO.md" || base == "kratos_template_name" || strings.HasSuffix(base, ".exe")
}

// isTextFile 文本替换范围：按扩展名或特定文件名判定（大小写不敏感）。
func isTextFile(base string) bool {
	return textExts[strings.ToLower(filepath.Ext(base))] || textNames[strings.ToLower(base)]
}

// isBinary 与 git 一致的启发式：前 8000 字节出现 NUL 即视为二进制。
func isBinary(data []byte) bool {
	if len(data) > 8000 {
		data = data[:8000]
	}
	return bytes.IndexByte(data, 0) >= 0
}

// scaffold 把 root 复制到 dest，跳过排除项，对其中的文本文件先剔除模板自举内容块、
// 再替换占位符，并重命名含占位符的文件名。不修改 root 内的任何文件。
func scaffold(root, dest string, n names) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path == root {
				return nil
			}
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(dest, rel), 0o755)
		}
		if isSkippedFile(d.Name()) {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if isTextFile(d.Name()) && !isBinary(data) {
			data = []byte(applyTokens(stripTemplateOnly(d.Name(), string(data)), n))
		}
		// 文件名占位符（如 configs/kratos_template_name.yaml）
		out := filepath.Join(dest, filepath.Dir(rel), applyTokens(d.Name(), n))
		return os.WriteFile(out, data, info.Mode().Perm())
	})
}

// ensureDest 准备目标目录：不存在则创建；已存在则必须为空目录。
func ensureDest(dest string) error {
	info, err := os.Stat(dest)
	if err != nil {
		if !os.IsNotExist(err) {
			return err
		}
		return os.MkdirAll(dest, 0o755)
	}
	if !info.IsDir() {
		return fmt.Errorf("目标路径已存在且不是目录: %s", dest)
	}
	entries, err := os.ReadDir(dest)
	if err != nil {
		return err
	}
	if len(entries) > 0 {
		return fmt.Errorf("目标目录非空: %s", dest)
	}
	return nil
}

// findTemplateRoot 从 start 逐级向上定位模板根（go.mod 的 module 为 kratos_template）。
func findTemplateRoot(start string) (string, error) {
	dir := start
	for {
		if data, err := os.ReadFile(filepath.Join(dir, "go.mod")); err == nil &&
			strings.Contains(string(data), "module kratos_template") {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("未找到模板根目录（go.mod module kratos_template），请在模板项目内运行")
		}
		dir = parent
	}
}

func main() {
	name := flag.String("name", "", "新项目名（纯名字或模块路径，目录名取最后一段）")
	flag.Parse()
	if *name == "" {
		flag.Usage()
		os.Exit(1)
	}
	n, err := deriveNames(*name)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	wd, err := os.Getwd()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	root, err := findTemplateRoot(wd)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	dest := filepath.Join(filepath.Dir(root), n.Project)
	if dest == root {
		fmt.Fprintf(os.Stderr, "目标目录与模板根相同: %s\n", dest)
		os.Exit(1)
	}
	if err := ensureDest(dest); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := scaffold(root, dest, n); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("created: %s\n", dest)
	fmt.Println("后续步骤：进入新项目执行 make init（首次）与 make all（重新生成 pb.go 后方可编译运行）")
}
