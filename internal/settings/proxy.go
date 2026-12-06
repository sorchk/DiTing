package settings

import (
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// NewHTTPClient 构造按需走代理的 HTTP 客户端。
//
// proxyURL 支持 http、https、socks5、socks5h 四种协议；
// proxyURL 为空时返回直连客户端；协议不支持时返回错误。
//
// timeout 是**整体**超时：覆盖「发出请求到读完响应体」的整个过程。
// 适合响应体不大的场景（模型 API 调用、健康检查）。
// 大体积下载请用 NewBulkHTTPClient。
func NewHTTPClient(proxyURL string, timeout time.Duration) (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if err := applyProxy(tr, proxyURL); err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &http.Client{Transport: tr, Timeout: timeout}, nil
}

// 大体积下载客户端的固定参数。
const (
	// bulkHeaderTimeout 是等待**响应头**的上限。
	//
	// NVD 的 API 2.0 在 120 天窗口 + 2000 条/页时，服务端要先算完整个页面
	// 才吐响应头，这一步可能耗时几十秒；给太短会在"上游还没算完"时就误杀。
	bulkHeaderTimeout = 5 * time.Minute
	// bulkOverallTimeout 是整个请求（含读完响应体）的上限。
	//
	// 它只兜底"连接彻底卡死"这种极端情况，正常的大文件下载远达不到
	// （OSV 的 npm 生态包约 214MB，慢速链路下也可能要几十分钟）。
	bulkOverallTimeout = 60 * time.Minute
	// defaultIdleTimeout 是缺省的空闲读超时（连续多久没收到数据即判死）。
	defaultIdleTimeout = 60 * time.Second
)

// NewBulkHTTPClient 构造用于**大体积下载**的 HTTP 客户端（ETL 抓取用）。
//
// 为什么不能直接用 NewHTTPClient 的整体超时：ETL 抓的包体动辄几十上百 MB
// （NVD 单页 JSON 可达数十 MB，OSV 的 npm 生态包约 214MB）。http.Client.Timeout
// 覆盖的是"发请求到读完响应体"的整个过程，用它当超时会把**慢而稳定**的下载
// 判死，表现为：
//
//	读取 NVD 响应失败：context deadline exceeded
//	(Client.Timeout or context cancellation while reading body)
//
// 这个错误发生在**读响应体**阶段：上游已经开始回数据，只是回得慢。
//
// 这里的语义改成三段式：
//   - 响应头超时（bulkHeaderTimeout）：上游迟迟不给响应头才算失败；
//   - 空闲读超时（idleTimeout）：**连续** idle 时间内一个字节都没收到才算失败，
//     连接卡死不会无限期挂住，而慢速但持续有数据的下载不受影响；
//   - 整体上限（bulkOverallTimeout）：兜底，防止极端情况下无限挂起。
//
// idleTimeout <= 0 时用 60 秒。
func NewBulkHTTPClient(proxyURL string, idleTimeout time.Duration) (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if err := applyProxy(tr, proxyURL); err != nil {
		return nil, err
	}
	tr.ResponseHeaderTimeout = bulkHeaderTimeout
	if idleTimeout <= 0 {
		idleTimeout = defaultIdleTimeout
	}
	return &http.Client{
		Transport: &idleTimeoutTransport{base: tr, idle: idleTimeout},
		Timeout:   bulkOverallTimeout,
	}, nil
}

// applyProxy 给传输层设置代理；proxyURL 为空时保持直连。
func applyProxy(tr *http.Transport, proxyURL string) error {
	if proxyURL == "" {
		return nil
	}
	u, err := url.Parse(proxyURL)
	if err != nil {
		return fmt.Errorf("解析代理地址失败：%w", err)
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
		tr.Proxy = http.ProxyURL(u)
	default:
		return fmt.Errorf("不支持的代理协议 %q", u.Scheme)
	}
	return nil
}
