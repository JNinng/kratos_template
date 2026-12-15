GOHOSTOS:=$(shell go env GOHOSTOS)
GOPATH:=$(shell go env GOPATH)
VERSION=$(shell git describe --tags --always)
COMMIT=$(shell git rev-parse HEAD)
DATE=$(shell git log -1 --format=%cI)

.PHONY: init
# init env
init:
	go install github.com/bufbuild/buf/cmd/buf@latest
	go install github.com/google/wire/cmd/wire@latest

.PHONY: wire
# generate wire injection
wire:
	go run -mod=mod github.com/google/wire/cmd/wire gen ./cmd/app

.PHONY: config
# generate internal proto
config:
	buf generate --template buf.gen.config.yaml

.PHONY: api
# generate api proto
api:
	buf generate --template buf.gen.yaml

.PHONY: build
# build
build:
	go build -ldflags "-X go_template/pkg/version.Version=$(VERSION) -X go_template/pkg/version.Commit=$(COMMIT) -X go_template/pkg/version.Date=$(DATE)" -o ./bin/ ./...

.PHONY: release
# release build (goreleaser, output to build/dist/)
release:
	cd build && goreleaser release --snapshot --skip=publish --clean

.PHONY: fmt
# format code (gofmt simplify)
fmt:
	gofmt -s -w .

.PHONY: fix
# go fix (update code to use new APIs)
fix:
	go fix ./...

.PHONY: vet
# vet code
vet:
	go vet ./...

.PHONY: lint
# fmt + fix + vet all in one
lint: fmt fix vet

.PHONY: generate
# generate
generate:
	go generate ./...
	go mod tidy

.PHONY: all
# generate all
all:
	make api
	make config
	make wire
	make generate

# show help
help:
	@echo ''
	@echo 'Usage:'
	@echo ' make [target]'
	@echo ''
	@echo 'Targets:'
	@awk '/^[a-zA-Z\-\_0-9]+:/ { \
	helpMessage = match(lastLine, /^# (.*)/); \
		if (helpMessage) { \
			helpCommand = substr($$1, 0, index($$1, ":")); \
			helpMessage = substr(lastLine, RSTART + 2, RLENGTH); \
			printf "\033[36m%-22s\033[0m %s\n", helpCommand,helpMessage; \
		} \
	} \
	{ lastLine = $$0 }' $(MAKEFILE_LIST)

.DEFAULT_GOAL := help
