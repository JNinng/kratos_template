package app

import (
	"github.com/spf13/cobra"

	"kratos_template/pkg/version"
)

// versionCmd 输出构建版本信息（版本号、commit、构建日期、Go 版本）。
var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "输出版本信息",
	Run: func(*cobra.Command, []string) {
		version.Print()
	},
}
