// Package logger 公共构建辅助：日志实例的通用构造件
// （级别解析、编码器、输出目标），供本包及 datalog 等多实例场景复用。
package logger

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"go.uber.org/zap/zapcore"
	"gopkg.in/natefinch/lumberjack.v2"

	"kratos_template/internal/conf"
)

// parseLevel 解析日志级别，空串默认 info。
func parseLevel(s string) (zapcore.Level, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return zapcore.InfoLevel, nil
	}
	var l zapcore.Level
	if err := l.UnmarshalText([]byte(s)); err != nil {
		return 0, fmt.Errorf("invalid log level %q: %w", s, err)
	}
	return l, nil
}

// newEncoder 根据格式构建编码器：json 用 JSON 编码器，text 用 console 编码器。
func newEncoder(format string) (zapcore.Encoder, error) {
	cfg := zapcore.EncoderConfig{
		TimeKey:        "time",
		LevelKey:       "level",
		NameKey:        zapcore.OmitKey,
		CallerKey:      "caller",
		MessageKey:     "msg",
		StacktraceKey:  "stacktrace",
		LineEnding:     zapcore.DefaultLineEnding,
		EncodeLevel:    zapcore.LowercaseLevelEncoder,
		EncodeTime:     zapcore.RFC3339TimeEncoder,
		EncodeDuration: zapcore.SecondsDurationEncoder,
		EncodeCaller:   zapcore.ShortCallerEncoder,
	}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "json":
		return zapcore.NewJSONEncoder(cfg), nil
	case "text":
		return zapcore.NewConsoleEncoder(cfg), nil
	default:
		return nil, fmt.Errorf("invalid log format %q: must be json or text", format)
	}
}

// consoleFormat 返回控制台输出格式：console_format 未配置（空串）时跟随 format。
func consoleFormat(cfg *conf.Log) string {
	if s := strings.TrimSpace(cfg.GetConsoleFormat()); s != "" {
		return s
	}
	return cfg.GetFormat()
}

// newFileWriter 构建轮转日志文件输出目标。
func newFileWriter(cfg *conf.Log) (zapcore.WriteSyncer, io.Closer, error) {
	if cfg.GetPath() == "" {
		return nil, nil, errors.New("log path is empty")
	}
	lj := &lumberjack.Logger{
		Filename:   cfg.GetPath(),
		MaxSize:    int(cfg.GetMaxSize()),
		MaxAge:     int(cfg.GetMaxAge()),
		MaxBackups: int(cfg.GetMaxBackups()),
		Compress:   cfg.GetCompress(),
		LocalTime:  true,
	}
	return zapcore.AddSync(lj), lj, nil
}

// newCore 由配置构建日志核心：文件按 format 编码，控制台按 console_format
// 编码（未配置时跟随 format），两者同时启用时用 NewTee 合并各自编码。
func newCore(cfg *conf.Log) (zapcore.Core, io.Closer, error) {
	level, err := parseLevel(cfg.GetLevel())
	if err != nil {
		return nil, nil, err
	}

	var cores []zapcore.Core
	var closer io.Closer
	if cfg.GetPath() != "" {
		enc, err := newEncoder(cfg.GetFormat())
		if err != nil {
			return nil, nil, err
		}
		w, c, err := newFileWriter(cfg)
		if err != nil {
			return nil, nil, err
		}
		cores = append(cores, zapcore.NewCore(enc, w, level))
		closer = c
	}
	if cfg.GetToConsole() {
		enc, err := newEncoder(consoleFormat(cfg))
		if err != nil {
			return nil, nil, err
		}
		cores = append(cores, zapcore.NewCore(enc, zapcore.Lock(os.Stdout), level))
	}
	if len(cores) == 0 {
		return nil, nil, errors.New("no log sink: set path or enable to_console")
	}
	if len(cores) == 1 {
		return cores[0], closer, nil
	}
	return zapcore.NewTee(cores...), closer, nil
}
