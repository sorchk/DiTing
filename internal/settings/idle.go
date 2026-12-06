package settings

import (
	"fmt"
	"io"
	"net/http"
	"time"
)

// idleChunkSize 是空闲读超时包装器每次向底层读取的块大小。
const idleChunkSize = 32 << 10

// idleTimeoutTransport 给所有响应体套上一层"空闲读超时"。
//
// 只包装响应体，不改请求本身：请求头阶段由 Transport.ResponseHeaderTimeout
// 负责，响应体阶段由这里的空闲超时负责。
type idleTimeoutTransport struct {
	base http.RoundTripper
	idle time.Duration
}

// RoundTrip 发起请求并把响应体换成空闲超时包装体。
func (t *idleTimeoutTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.Body != nil {
		resp.Body = &idleTimeoutBody{body: resp.Body, timeout: t.idle}
	}
	return resp, nil
}

// CloseIdleConnections 透传到底层传输层：
// 否则 http.Client.CloseIdleConnections() 找不到实现，连接池不会及时回收。
func (t *idleTimeoutTransport) CloseIdleConnections() {
	if c, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

// idleTimeoutBody 给响应体加"空闲读超时"。
//
// 语义：**连续** idle 时间内一个字节都没读到才算超时。
//
// 为什么不用 http.Client.Timeout：那是一次性给整个请求（含响应体）设上限，
// 大体积下载会被误杀（慢而稳定的传输同样会超时）。
// 空闲超时只看"有没有数据在来"，因此慢速下载能通过，卡死的连接会被掐断。
type idleTimeoutBody struct {
	body    io.ReadCloser
	timeout time.Duration
	// buf 存放上一次读回来的、没装进调用方缓冲区的剩余字节。
	buf []byte
}

// Read 读数据；空闲超时内没有任何数据时返回错误。
func (b *idleTimeoutBody) Read(p []byte) (int, error) {
	if len(b.buf) > 0 {
		n := copy(p, b.buf)
		b.buf = b.buf[n:]
		return n, nil
	}

	// 用独立缓冲区读取，再拷给调用方：超时分支里底层读可能晚于本函数返回，
	// 直接写调用方的 p 会造成数据竞争。
	chunk := make([]byte, idleChunkSize)
	type readResult struct {
		n   int
		err error
	}
	for {
		ch := make(chan readResult, 1)
		go func() {
			n, err := b.body.Read(chunk)
			ch <- readResult{n: n, err: err}
		}()

		timer := time.NewTimer(b.timeout)
		select {
		case r := <-ch:
			timer.Stop()
			if r.n > 0 {
				n := copy(p, chunk[:r.n])
				if n < r.n {
					b.buf = append(b.buf[:0], chunk[n:r.n]...)
				}
				return n, nil
			}
			if r.err != nil {
				return 0, r.err
			}
			// (0, nil)：底层既没给数据也没给错误，继续等下一块。
		case <-timer.C:
			// 空闲超时：关闭底层响应体，让阻塞中的 Read 尽快返回，
			// 同时让这条连接不再被复用。
			_ = b.body.Close()
			return 0, fmt.Errorf("读取响应体空闲超时（%v 内没有收到数据）", b.timeout)
		}
	}
}

// Close 关闭底层响应体。
func (b *idleTimeoutBody) Close() error {
	return b.body.Close()
}
