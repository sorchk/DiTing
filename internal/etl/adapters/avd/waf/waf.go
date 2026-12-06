// Package waf 实现阿里云风控（ssxmod）请求签名的纯 Go 复刻。
//
// 背景（2026-12-06 实测 https://avd.aliyun.com）：
//   - 站点除首页外，列表页（/nonvd/list、/nvd/list）与详情页（/detail）都挂了阿里云风控：
//     未签名的请求会拿到一个 26KB 的混淆 JS 挑战页，而不是真实内容；
//   - 挑战脚本算出一个查询参数（avd.aliyun.com 上是 timestamp__1384），
//     把它附加到原 URL 上，服务端就能识别出是正常浏览器发的请求。
//
// 为什么自己复刻而不是内嵌 JS 引擎：
//   - 本仓库依赖极少是既定原则，不愿意为一次抓取引入 JS 引擎（goja 等）；
//   - 签名算法已经完整逆向（见下），复刻只需要几百行纯 Go。
//
// 算法三段式（与站点挑战脚本逐位一致，testdata 里有 704 组对拍向量）：
//
//	sig  = 32 位混合哈希：对 encodeURIComponent(URL) 逐字符 N = ((N<<7)-N)+398+code
//	payload = "<sig>|<指纹段>|<毫秒时间戳>|1"
//	value = uu(payload)          —— LZW 变体 + 6 位分组 + 自定义字母表
//
// 服务端只校验 sig、time 戳时效与尾段 "1"，指纹段不参与校验（已实测）。
package waf

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

// alphabet 是站点使用的自定义 base64 字母表（65 个字符，编码只用前 64 个）。
// 注意：不同阿里云站点可能只差一个字符（例如把 '+' 换成 '_'），换站点时要重新核对。
const alphabet = "DGi0YA7BemWnQjCl4+bR3f8SKIF9tUz/xhr2oEOgPpac=61ZqwTudLkM5vHyNXsVJ"

// paramPrefixes 是参数名前缀表，下标由 host 的字符码和对 9 取模决定。
var paramPrefixes = [9]string{
	"type__", "refer__", "ipcity__", "md5__", "decode__",
	"encode__", "time__", "timestamp__", "type__",
}

// Fingerprint 是签名载荷第二段（浏览器指纹）。
//
// 服务端不校验这一段的具体内容（实测填任意字符串都能放行），
// 但为了与真实浏览器保持一致，这里填一个长度合理的常量。
const Fingerprint = "0"

// bitsPerChar 是每个输出字符承载的位数。
const bitsPerChar = 6

// Sign 给原始 URL 生成带签名的 URL。
//
// 生成的 URL 在原查询参数后追加 `<参数名>=<签名值>`，例如：
//
//	https://avd.aliyun.com/nonvd/list?page=2
//	→ https://avd.aliyun.com/nonvd/list?page=2&timestamp__1384=n4mxuD0DBDgD9GiKDsAoYK0%3DNi%3DD8YBCQWBR0eD
//
// now 用于填签名里的时间戳（毫秒），服务端只接受一个较短的时间窗。
func Sign(rawURL string, now time.Time) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("解析 URL 失败：%w", err)
	}
	if u.Scheme == "" || u.Host == "" {
		return "", errors.New("URL 必须包含协议与主机名")
	}

	normalized := Normalize(u)
	payload := fmt.Sprintf("%d|%s|%d|1", SigHash(normalized), Fingerprint, now.UnixMilli())
	value := uuEncode(payload)

	name := ParamName(u.Host)
	return mergeQuery(u, name, value), nil
}

// Normalize 还原站点脚本里用于计算签名的 URL 规范化：
// protocol + '//' + host + pathname + search。
//
// 注意：站点脚本算签名时**不含 hash**（X(url, true)），但最终返回的 URL 会带上 hash。
func Normalize(u *url.URL) string {
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	search := ""
	if u.RawQuery != "" {
		search = "?" + u.RawQuery
	}
	return u.Scheme + "://" + u.Host + path + search
}

// mergeQuery 把签名参数并进原查询串（同名参数先移除）。
func mergeQuery(u *url.URL, name, value string) string {
	merged := name + "=" + encodeURIComponent(value)

	var kept []string
	if u.RawQuery != "" {
		for _, part := range strings.Split(u.RawQuery, "&") {
			key := part
			if i := strings.IndexByte(part, '='); i >= 0 {
				key = part[:i]
			}
			if decoded, err := url.QueryUnescape(key); err == nil {
				key = decoded
			}
			if key == name {
				continue
			}
			kept = append(kept, part)
		}
	}

	search := ""
	if len(kept) > 0 {
		search = "?" + strings.Join(kept, "&") + "&"
	} else {
		search = "?"
	}
	search += merged

	out := *u
	out.RawQuery = ""
	out.ForceQuery = false
	// url.URL.String 会重新拼 query，这里直接拼字符串更可控。
	base := out.Scheme + "://" + out.Host
	path := out.EscapedPath()
	if path == "" {
		path = "/"
	}
	res := base + path + search
	if frag := out.EscapedFragment(); frag != "" {
		res += "#" + frag
	}
	return res
}

// SigHash 是站点脚本里的 sig：对 encodeURIComponent(URL) 逐字符做 32 位混合哈希。
func SigHash(raw string) int32 {
	var n int32
	for _, c := range encodeURIComponent(raw) {
		n = int32(int64(n<<7) - int64(n) + 398 + int64(c))
	}
	return n
}

// ParamName 返回该 host 使用的签名参数名（如 timestamp__1384）。
func ParamName(host string) string {
	sum := 0
	for _, c := range host {
		sum += int(c)
	}
	return paramPrefixes[sum%len(paramPrefixes)] + strconv.Itoa(sum%10000)
}

// encodeURIComponent 等价实现（与 JS 的 encodeURIComponent 行为一致）。
func encodeURIComponent(s string) string {
	const safe = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.!~*'()"
	var b strings.Builder
	for _, c := range []byte(s) {
		if strings.IndexByte(safe, c) >= 0 {
			b.WriteByte(c)
			continue
		}
		b.WriteString("%")
		const hex = "0123456789ABCDEF"
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&0x0f])
	}
	return b.String()
}

// uuEncode 等价于站点脚本里的 uu(input, 6, cb)：
// LZW 变体字典编码 + 每 6 位一个自定义字母表字符。
func uuEncode(data string) string {
	if data == "" {
		return ""
	}

	units := utf16.Encode([]rune(data))

	dict := make(map[string]int, len(units))
	created := make(map[string]bool, len(units))
	nextCode := 3
	numBits := 2
	enlargeIn := 2

	var out strings.Builder
	value := 0  // 位缓冲
	filled := 0 // 缓冲里已有的位数

	writeBit := func(bit int) {
		value = (value << 1) | bit
		if filled == bitsPerChar-1 {
			out.WriteByte(alphabet[value])
			value, filled = 0, 0
			return
		}
		filled++
	}
	writeCode := func(code, count int) { // 码值按低位优先逐位写出
		for i := 0; i < count; i++ {
			writeBit(code & 1)
			code >>= 1
		}
	}
	writeZeros := func(count int) {
		for i := 0; i < count; i++ {
			writeBit(0)
		}
	}
	// 输出一个字典条目：created 标记的只能是一个字符。
	emit := func(key string, codeUnit uint16) {
		if created[key] {
			if codeUnit < 256 {
				writeZeros(numBits)
				writeCode(int(codeUnit), 8)
			} else {
				writeBit(1)
				writeZeros(numBits - 1)
				writeCode(int(codeUnit), 16)
			}
			enlargeIn--
			if enlargeIn == 0 {
				enlargeIn = 1 << numBits
				numBits++
			}
			delete(created, key)
			return
		}
		writeCode(dict[key], numBits)
	}

	cur := []uint16{}
	for _, cu := range units {
		single := u16Key([]uint16{cu})
		if _, ok := dict[single]; !ok {
			dict[single] = nextCode
			nextCode++
			created[single] = true
		}
		combined := append(append([]uint16{}, cur...), cu)
		if _, ok := dict[u16Key(combined)]; ok {
			cur = combined
			continue
		}
		if len(cur) > 0 {
			emit(u16Key(cur), cur[0])
		}
		enlargeIn--
		if enlargeIn == 0 {
			enlargeIn = 1 << numBits
			numBits++
		}
		dict[u16Key(combined)] = nextCode
		nextCode++
		cur = []uint16{cu}
	}
	if len(cur) > 0 {
		emit(u16Key(cur), cur[0])
		enlargeIn--
		if enlargeIn == 0 {
			enlargeIn = 1 << numBits
			numBits++
		}
	}

	// 结束标记：值为 2 的 numBits 位。
	writeCode(2, numBits)
	// 补齐到整字符：再移位直到凑满 6 位，输出最后一个字符。
	for {
		value <<= 1
		if filled == bitsPerChar-1 {
			out.WriteByte(alphabet[value])
			break
		}
		filled++
	}
	return out.String()
}

// u16Key 把 UTF-16 码元序列拼成字典键（两字节一码元，避免代理对歧义）。
func u16Key(units []uint16) string {
	b := make([]byte, 0, len(units)*2)
	for _, u := range units {
		b = append(b, byte(u), byte(u>>8))
	}
	return string(b)
}
