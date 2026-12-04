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
func NewHTTPClient(proxyURL string, timeout time.Duration) (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if proxyURL != "" {
		u, err := url.Parse(proxyURL)
		if err != nil {
			return nil, fmt.Errorf("解析代理地址失败：%w", err)
		}
		switch u.Scheme {
		case "http", "https", "socks5", "socks5h":
			tr.Proxy = http.ProxyURL(u)
		default:
			return nil, fmt.Errorf("不支持的代理协议 %q", u.Scheme)
		}
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &http.Client{Transport: tr, Timeout: timeout}, nil
}
