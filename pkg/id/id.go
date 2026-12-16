package id

import (
	"encoding/binary"
	"fmt"
	"kratos_template/pkg/ip"
	"math/rand/v2"
	"os"

	"go.opentelemetry.io/otel/trace"
)

// InstantiateId 实例ID，IP + 进程ID
func InstantiateId() string {
	ip := ip.Get()
	return fmt.Sprintf("%s-%d", ip, os.Getpid())
}

// NewTraceID 生成 W3C 格式 TraceID（32 位 hex），零值无效时重试。
func NewTraceID() trace.TraceID {
	tid := trace.TraceID{}
	for {
		binary.NativeEndian.PutUint64(tid[:8], rand.Uint64())
		binary.NativeEndian.PutUint64(tid[8:], rand.Uint64())
		if tid.IsValid() {
			break
		}
	}
	return tid
}

// NewSpanID 生成 W3C 格式 SpanID（16 位 hex）
func NewSpanID() trace.SpanID {
	sid := trace.SpanID{}
	for {
		binary.NativeEndian.PutUint64(sid[:], rand.Uint64())
		if sid.IsValid() {
			break
		}
	}
	return sid
}
