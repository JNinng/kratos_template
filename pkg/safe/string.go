package safe

import "strings"

// MaxByteSize SafeBody 的截断阈值（字节）。
const MaxByteSize = 4 * 1024

// SafeBody 将 body 转为字符串用于日志展示，超过 MaxByteSize 截断并追加标记。
func SafeBody(b []byte) string {
	if len(b) > MaxByteSize {
		return string(b[:MaxByteSize]) + "... [truncated]"
	}
	return string(b)
}

// MaskString 掩饰中间部分，支持指定前后显示的位数
// front: 前面保留的字符数
// back: 后面保留的字符数
// mask: 用于替换中间部分的字符串
func MaskString(s string, front, back int, mask string) string {
	if s == "" || len(s) <= front+back {
		return mask
	}
	// 处理负数情况
	if front < 0 {
		front = 2
	}
	if back < 0 {
		back = 2
	}

	// 转换为 rune 切片以正确处理 Unicode 字符
	rs := []rune(s)
	length := len(rs)

	// 如果前后保留位数之和大于等于字符串长度，直接返回原字符串
	if front+back >= length {
		return s
	}

	// 使用 strings.Builder 高效构建字符串
	var builder strings.Builder

	// 预分配足够的容量，避免多次扩容
	maskRunes := []rune(mask)
	totalLen := front + len(maskRunes) + back
	builder.Grow(totalLen)

	// 追加前部分
	builder.WriteString(string(rs[:front]))
	// 追加掩码
	builder.WriteString(mask)
	// 追加后部分
	builder.WriteString(string(rs[length-back:]))

	return builder.String()
}

// MaskString4 掩饰为“****”
func MaskString4(s string, front, back int) string {
	return MaskString(s, front, back, "****")
}
