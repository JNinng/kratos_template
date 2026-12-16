package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// write 测试夹具：写文本文件。
func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("创建目录失败: %v", err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("写文件失败: %v", err)
	}
}

// assertFileContent 断言文件内容精确相等。
func assertFileContent(t *testing.T, path, want string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取 %s 失败: %v", path, err)
	}
	if string(data) != want {
		t.Errorf("%s 内容 = %q, want %q", path, string(data), want)
	}
}

// assertAbsent 断言路径不存在。
func assertAbsent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("%s 应不存在, stat err = %v", path, err)
	}
}

// assertNotContains 断言文件内容不含指定子串。
func assertNotContains(t *testing.T, path, substr string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取 %s 失败: %v", path, err)
	}
	if strings.Contains(string(data), substr) {
		t.Errorf("%s 不应包含 %q", path, substr)
	}
}

func TestDeriveNames_PlainName_DerivesAllForms(t *testing.T) {
	n, err := deriveNames("my_project")
	if err != nil {
		t.Fatalf("纯名字派生失败: %v", err)
	}
	if n.Module != "my_project" {
		t.Errorf("Module = %q, want my_project", n.Module)
	}
	if n.Project != "my_project" {
		t.Errorf("Project = %q, want my_project", n.Project)
	}
	if n.EnvPrefix != "MY_PROJECT" {
		t.Errorf("EnvPrefix = %q, want MY_PROJECT", n.EnvPrefix)
	}
	if n.PkgSeg != "my_project" {
		t.Errorf("PkgSeg = %q, want my_project", n.PkgSeg)
	}
}

func TestDeriveNames_ModulePath_TakesLastSegmentAsProject(t *testing.T) {
	n, err := deriveNames("example.com/my_project")
	if err != nil {
		t.Fatalf("模块路径派生失败: %v", err)
	}
	if n.Module != "example.com/my_project" {
		t.Errorf("Module = %q, want example.com/my_project", n.Module)
	}
	if n.Project != "my_project" {
		t.Errorf("Project = %q, want my_project", n.Project)
	}
	if n.EnvPrefix != "MY_PROJECT" {
		t.Errorf("EnvPrefix = %q, want MY_PROJECT", n.EnvPrefix)
	}
	if n.PkgSeg != "my_project" {
		t.Errorf("PkgSeg = %q, want my_project", n.PkgSeg)
	}
}

func TestDeriveNames_DirtyName_NormalizesPrefixAndPkgSeg(t *testing.T) {
	n, err := deriveNames("My-App.v2")
	if err != nil {
		t.Fatalf("含点连字符大写的名字派生失败: %v", err)
	}
	if n.Module != "My-App.v2" {
		t.Errorf("Module = %q, want My-App.v2（模块路径保持原样）", n.Module)
	}
	if n.EnvPrefix != "MY_APP_V2" {
		t.Errorf("EnvPrefix = %q, want MY_APP_V2", n.EnvPrefix)
	}
	if n.PkgSeg != "my_app_v2" {
		t.Errorf("PkgSeg = %q, want my_app_v2", n.PkgSeg)
	}
}

func TestDeriveNames_InvalidNames_ReturnError(t *testing.T) {
	// 异常路径：空名、非法字符、空分段、首字符非字母数字、与模板占位符冲突
	invalid := []string{
		"",
		"my project",
		"my|project",
		"/my_project",
		"my_project/",
		"a//b",
		".my",
		"kratos_template_x",
		"example.com/kratos_template_x",
		"MY-KRATOS-TEMPLATE",
	}
	for _, name := range invalid {
		if _, err := deriveNames(name); err == nil {
			t.Errorf("项目名 %q 应返回错误", name)
		}
	}
}

func TestApplyTokens_PlainName_ReplacesAllPlaceholders(t *testing.T) {
	n, err := deriveNames("my_project")
	if err != nil {
		t.Fatalf("派生失败: %v", err)
	}
	got := applyTokens("module kratos_template\nname: kratos_template_name\nenv: KRATOS_TEMPLATE_LOG_LEVEL", n)
	want := "module my_project\nname: my_project\nenv: MY_PROJECT_LOG_LEVEL"
	if got != want {
		t.Errorf("替换结果 = %q, want %q", got, want)
	}
}

func TestApplyTokens_ModulePath_ImportsUseFullPath(t *testing.T) {
	n, err := deriveNames("example.com/my_project")
	if err != nil {
		t.Fatalf("派生失败: %v", err)
	}
	got := applyTokens(`"kratos_template/internal/conf"`, n)
	want := `"example.com/my_project/internal/conf"`
	if got != want {
		t.Errorf("替换结果 = %q, want %q", got, want)
	}
}

func TestApplyTokens_LongBeforeShort_KeepsNameTokenIntact(t *testing.T) {
	// kratos_template_name 须先于 kratos_template 替换，顺序颠倒会残留 _name
	n, err := deriveNames("app")
	if err != nil {
		t.Fatalf("派生失败: %v", err)
	}
	if got := applyTokens("kratos_template_name", n); got != "app" {
		t.Errorf("替换结果 = %q, want app", got)
	}
}

func TestApplyTokens_DirtyProject_PkgSegSanitized(t *testing.T) {
	n, err := deriveNames("My-App")
	if err != nil {
		t.Fatalf("派生失败: %v", err)
	}
	got := applyTokens("package kratos_template_name.api;\njava com.kratos_template_name.api.crypto.v1", n)
	want := "package my_app.api;\njava com.my_app.api.crypto.v1"
	if got != want {
		t.Errorf("替换结果 = %q, want %q", got, want)
	}
}

func TestApplyTokens_NoPlaceholder_ReturnsUnchanged(t *testing.T) {
	n, err := deriveNames("my_project")
	if err != nil {
		t.Fatalf("派生失败: %v", err)
	}
	const s = "nothing here # ${app.name}"
	if got := applyTokens(s, n); got != s {
		t.Errorf("无占位符文本应原样返回, got %q", got)
	}
}

func TestStripTemplateOnly_MakefileWithNewTarget_StripsBlock(t *testing.T) {
	content := ".PHONY: run\nrun:\n\tgo run ./cmd/app\n\n" +
		".PHONY: new\n# scaffold new project from this template (args: make new NAME=my_project)\nnew:\n\tgo run ./tools/scaffold -name $(NAME)\n\n" +
		".PHONY: build\nbuild:\n\tgo build\n"
	want := ".PHONY: run\nrun:\n\tgo run ./cmd/app\n\n.PHONY: build\nbuild:\n\tgo build\n"
	if got := stripTemplateOnly("Makefile", content); got != want {
		t.Errorf("剔除结果 = %q, want %q", got, want)
	}
}

func TestStripTemplateOnly_MakefileWithoutNewTarget_ReturnsUnchanged(t *testing.T) {
	const content = ".PHONY: build\nbuild:\n\tgo build\n"
	if got := stripTemplateOnly("Makefile", content); got != content {
		t.Errorf("无标记应原样返回, got %q", got)
	}
}

func TestStripTemplateOnly_MakefileWithCRLF_StripsBlock(t *testing.T) {
	content := strings.ReplaceAll(".PHONY: run\nrun:\n\tgo run ./cmd/app\n\n"+
		".PHONY: new\n# scaffold new project from this template (args: make new NAME=my_project)\nnew:\n\tgo run ./tools/scaffold -name $(NAME)\n\n"+
		".PHONY: build\nbuild:\n\tgo build\n", "\n", "\r\n")
	want := strings.ReplaceAll(".PHONY: run\nrun:\n\tgo run ./cmd/app\n\n.PHONY: build\nbuild:\n\tgo build\n", "\n", "\r\n")
	if got := stripTemplateOnly("Makefile", content); got != want {
		t.Errorf("CRLF 剔除结果 = %q, want %q", got, want)
	}
}

func TestStripTemplateOnly_ReadmeWithScaffoldSection_StripsAll(t *testing.T) {
	content := "# kratos_template_name\n\n" +
		"├── tools/scaffold      # 脚手架：复制模板生成新项目（make new）\n" +
		"├── Makefile            # 代码生成、构建与本地运行（make api / config / all / run / new）\n\n" +
		"## 脚手架：生成新项目\n\n说明 make new。\n\n## 行尾约定\n\n统一 LF。\n"
	want := "# kratos_template_name\n\n" +
		"├── Makefile            # 代码生成、构建与本地运行（make api / config / all / run）\n\n" +
		"## 行尾约定\n\n统一 LF。\n"
	if got := stripTemplateOnly("README.md", content); got != want {
		t.Errorf("剔除结果 = %q, want %q", got, want)
	}
}

func TestStripTemplateOnly_ReadmeSectionAtTail_StripsTrailing(t *testing.T) {
	content := "## 部署\n\ndocker compose up -d。\n\n## 脚手架：生成新项目\n\n说明 make new。\n"
	want := "## 部署\n\ndocker compose up -d。\n"
	if got := stripTemplateOnly("README.md", content); got != want {
		t.Errorf("文件尾章节剔除结果 = %q, want %q", got, want)
	}
}

func TestStripTemplateOnly_ReadmeWithoutMarkers_ReturnsUnchanged(t *testing.T) {
	const content = "# demo\n\n正文。\n"
	if got := stripTemplateOnly("README.md", content); got != content {
		t.Errorf("无标记应原样返回, got %q", got)
	}
}

func TestStripTemplateOnly_OtherFile_ReturnsUnchanged(t *testing.T) {
	const content = ".PHONY: new\nnew:\n"
	if got := stripTemplateOnly("go.mod", content); got != content {
		t.Errorf("非 Makefile/README 应原样返回, got %q", got)
	}
}

func TestIsBinary(t *testing.T) {
	t.Run("含NUL字节_判定为二进制", func(t *testing.T) {
		if !isBinary([]byte{'k', 0, 'r'}) {
			t.Error("含 NUL 字节应判定为二进制")
		}
	})
	t.Run("纯文本_不判定为二进制", func(t *testing.T) {
		if isBinary([]byte("-----BEGIN RSA PRIVATE KEY-----")) {
			t.Error("纯文本不应判定为二进制")
		}
	})
	t.Run("边界_NUL在第8000字节_判定为二进制", func(t *testing.T) {
		data := []byte(strings.Repeat("a", 8000))
		data[7999] = 0
		if !isBinary(data) {
			t.Error("第 8000 字节的 NUL 应被检测")
		}
	})
	t.Run("边界_NUL在8000之后_不判定为二进制", func(t *testing.T) {
		data := []byte(strings.Repeat("a", 8001))
		data[8000] = 0
		if isBinary(data) {
			t.Error("8000 字节之后的 NUL 不在扫描范围")
		}
	})
}

func TestIsTextFile(t *testing.T) {
	texts := []string{"main.go", "crypto.proto", "go.mod", "config.yaml", "buf.gen.yaml",
		"openapi.yaml", "Makefile", "dockerfile", ".gitignore", ".gitattributes", "server.sh"}
	for _, name := range texts {
		if !isTextFile(name) {
			t.Errorf("%s 应判定为文本文件", name)
		}
	}
	binaries := []string{"k2026.pem", "logo.png", "somefile"}
	for _, name := range binaries {
		if isTextFile(name) {
			t.Errorf("%s 不应判定为文本文件", name)
		}
	}
}

func TestEnsureDest_NotExists_Creates(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "new")
	if err := ensureDest(dst); err != nil {
		t.Fatalf("创建目标目录失败: %v", err)
	}
	info, err := os.Stat(dst)
	if err != nil || !info.IsDir() {
		t.Errorf("目标目录应存在且为目录, stat err = %v", err)
	}
}

func TestEnsureDest_ExistsEmpty_Ok(t *testing.T) {
	dst := t.TempDir()
	if err := ensureDest(dst); err != nil {
		t.Errorf("空目标目录应通过: %v", err)
	}
}

func TestEnsureDest_ExistsNonEmpty_ReturnError(t *testing.T) {
	dst := t.TempDir()
	write(t, filepath.Join(dst, "occupied.txt"), "x")
	if err := ensureDest(dst); err == nil {
		t.Error("非空目标目录应返回错误")
	}
}

func TestEnsureDest_ExistsFile_ReturnError(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "afile")
	write(t, dst, "x")
	if err := ensureDest(dst); err == nil {
		t.Error("目标为文件应返回错误")
	}
}

func TestFindTemplateRoot_FromSubdir_FindsRoot(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "go.mod"), "module kratos_template\n")
	sub := filepath.Join(root, "tools", "scaffold")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatalf("创建子目录失败: %v", err)
	}
	got, err := findTemplateRoot(sub)
	if err != nil {
		t.Fatalf("定位模板根失败: %v", err)
	}
	if got != root {
		t.Errorf("模板根 = %q, want %q", got, root)
	}
}

func TestFindTemplateRoot_NoMarker_ReturnError(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "go.mod"), "module other\n")
	if _, err := findTemplateRoot(dir); err == nil {
		t.Error("无模板标记应返回错误")
	}
}

func TestScaffold_FixtureTree_CopiesReplacesSkipsStrips(t *testing.T) {
	src := t.TempDir()
	write(t, filepath.Join(src, "go.mod"), "module kratos_template\n")
	write(t, filepath.Join(src, "Makefile"), ".PHONY: run\nrun:\n\tgo run ./cmd/app\n\n"+
		".PHONY: new\n# scaffold new project from this template (args: make new NAME=my_project)\nnew:\n\tgo run ./tools/scaffold -name $(NAME)\n\n")
	write(t, filepath.Join(src, "configs", "kratos_template_name.yaml"), "app:\n  name: kratos_template_name\n")
	write(t, filepath.Join(src, "internal", "conf", "conf.proto"), "package kratos_template_name.api;\n")
	write(t, filepath.Join(src, "scripts", "server.sh"), "SERVICE_NAME=\"kratos_template_name\"\n")
	write(t, filepath.Join(src, "tools", "scaffold", "main.go"), "package main\n")
	bin := []byte{'k', 0, 'r'}
	write(t, filepath.Join(src, "certs", "blob.bin"), string(bin))
	write(t, filepath.Join(src, "logs", "app.log"), "runtime log\n")
	write(t, filepath.Join(src, "TODO.md"), "- 待办\n")
	write(t, filepath.Join(src, "app.exe"), "MZ fake")
	write(t, filepath.Join(src, "kratos_template_name"), "binary artifact")

	dst := t.TempDir()
	n, err := deriveNames("example.com/my_project")
	if err != nil {
		t.Fatalf("派生失败: %v", err)
	}
	if err := scaffold(src, dst, n); err != nil {
		t.Fatalf("复制失败: %v", err)
	}

	// 文本替换：module 用完整路径，项目名用末段
	assertFileContent(t, filepath.Join(dst, "go.mod"), "module example.com/my_project\n")
	assertFileContent(t, filepath.Join(dst, "Makefile"), ".PHONY: run\nrun:\n\tgo run ./cmd/app\n\n")
	assertFileContent(t, filepath.Join(dst, "configs", "my_project.yaml"), "app:\n  name: my_project\n")
	assertFileContent(t, filepath.Join(dst, "internal", "conf", "conf.proto"), "package my_project.api;\n")
	assertFileContent(t, filepath.Join(dst, "scripts", "server.sh"), "SERVICE_NAME=\"my_project\"\n")

	// 旧基名的配置文件已重命名
	assertAbsent(t, filepath.Join(dst, "configs", "kratos_template_name.yaml"))

	// tools/ 不复制
	assertAbsent(t, filepath.Join(dst, "tools"))

	// 二进制文件原样复制
	data, err := os.ReadFile(filepath.Join(dst, "certs", "blob.bin"))
	if err != nil {
		t.Fatalf("读取二进制复制结果失败: %v", err)
	}
	if !bytesEqual(data, bin) {
		t.Errorf("二进制内容被改动: %v", data)
	}

	// 排除项不复制
	assertAbsent(t, filepath.Join(dst, "logs"))
	assertAbsent(t, filepath.Join(dst, "TODO.md"))
	assertAbsent(t, filepath.Join(dst, "app.exe"))
	assertAbsent(t, filepath.Join(dst, "kratos_template_name"))

	// 源模板不被修改（隔离性）
	assertFileContent(t, filepath.Join(src, "configs", "kratos_template_name.yaml"), "app:\n  name: kratos_template_name\n")
	assertFileContent(t, filepath.Join(src, "go.mod"), "module kratos_template\n")
	assertFileContent(t, filepath.Join(src, "Makefile"), ".PHONY: run\nrun:\n\tgo run ./cmd/app\n\n"+
		".PHONY: new\n# scaffold new project from this template (args: make new NAME=my_project)\nnew:\n\tgo run ./tools/scaffold -name $(NAME)\n\n")
}

// bytesEqual 字节切片相等判断。
func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
