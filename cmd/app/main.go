package main

import (
	"os"

	"kratos_template/internal/app"
)

func main() {
	if err := app.Execute(wireApp); err != nil {
		os.Exit(1)
	}
}
