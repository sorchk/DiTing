package nvd

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/diting/diting/internal/etl"
)

// TestFetch_RetriesTruncatedBody 响应体读了一半就断了（网络抖动 / 连接重置）：
// 这一页**没拿到**，必须退避后重发同一个请求，而不是把整轮同步判死。
//
// 这条用例覆盖的是线上真实故障：
//
//	读取 NVD 响应失败：context deadline exceeded
//	(Client.Timeout or context cancellation while reading body)
func TestFetch_RetriesTruncatedBody(t *testing.T) {
	f, base := newTestServer(t, func(idx int, q url.Values) (int, map[string]string, string) {
		if idx == 0 {
			// 声明 Content-Length 但只写一部分：客户端读体必然失败（unexpected EOF）。
			return http.StatusOK, map[string]string{"Content-Length": "65536"}, nvdPage(1, vulnCVE("CVE-2024-0001"))
		}
		return http.StatusOK, nil, nvdPage(1, vulnCVE("CVE-2024-0001"))
	})
	a := newTestAdapter(base)
	a.MaxRetries = 2
	a.Backoff = 5 * time.Millisecond

	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("抓取失败（读体失败应重试而不是直接报错）：%v", err)
	}
	if len(batch.Records) != 1 {
		t.Fatalf("期望 1 条记录，实际 %d 条", len(batch.Records))
	}
	if f.count() != 2 {
		t.Fatalf("期望 2 次请求（首次失败 + 重试一次），实际 %d 次", f.count())
	}
}

// TestFetch_BodyReadFailureSurfacesAfterRetries 连续读体失败到耗尽重试：
// 错误信息必须保留「读取 NVD 响应失败」这个上下文，便于定位。
func TestFetch_BodyReadFailureSurfacesAfterRetries(t *testing.T) {
	f, base := newTestServer(t, func(idx int, q url.Values) (int, map[string]string, string) {
		return http.StatusOK, map[string]string{"Content-Length": "65536"}, nvdPage(1, vulnCVE("CVE-2024-0001"))
	})
	a := newTestAdapter(base)
	a.MaxRetries = 1
	a.Backoff = 5 * time.Millisecond

	_, err := a.Fetch(context.Background(), etl.Cursor{})
	if err == nil {
		t.Fatal("期望报错，实际返回 nil")
	}
	if !strings.Contains(err.Error(), "读取 NVD 响应失败") {
		t.Fatalf("错误 = %v，期望包含「读取 NVD 响应失败」", err)
	}
	if f.count() != 2 {
		t.Fatalf("期望 2 次请求（1 次 + 1 次重试），实际 %d 次", f.count())
	}
}

// TestFetch_ShrinksPageWhenResponseTooLarge 响应体超过上限：
// 调小分页后重试同一页，而不是把这一轮同步判死 —— 否则这个窗口永远抓不完。
func TestFetch_ShrinksPageWhenResponseTooLarge(t *testing.T) {
	orig := maxResponseBytes
	maxResponseBytes = 512
	defer func() { maxResponseBytes = orig }()

	f, base := newTestServer(t, func(idx int, q url.Values) (int, map[string]string, string) {
		if idx == 0 {
			// 故意超限：响应体比上限还大。
			big := nvdPage(1, vulnCVE("CVE-2024-0001")) + strings.Repeat(" ", 1024)
			return http.StatusOK, nil, big
		}
		return http.StatusOK, nil, nvdPage(1, vulnCVE("CVE-2024-0001"))
	})
	a := newTestAdapter(base)
	a.MaxRetries = 1
	a.Backoff = 5 * time.Millisecond

	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("抓取失败（响应体超限应调小分页重试）：%v", err)
	}
	if len(batch.Records) != 1 {
		t.Fatalf("期望 1 条记录，实际 %d 条", len(batch.Records))
	}
	if f.count() != 2 {
		t.Fatalf("期望 2 次请求（超限 + 缩小分页后重试），实际 %d 次", f.count())
	}
	if got := f.request(0).Get("resultsPerPage"); got != "2000" {
		t.Fatalf("首次请求 resultsPerPage = %q，期望 2000", got)
	}
	if got := f.request(1).Get("resultsPerPage"); got != "1000" {
		t.Fatalf("重试请求 resultsPerPage = %q，期望 1000（分页减半）", got)
	}
}

// TestFetch_TooLargeEventuallySurfaces 分页缩到下限仍然超限：必须报错，
// 不能无限重试。
func TestFetch_TooLargeEventuallySurfaces(t *testing.T) {
	orig := maxResponseBytes
	maxResponseBytes = 512
	defer func() { maxResponseBytes = orig }()

	f, base := newTestServer(t, func(idx int, q url.Values) (int, map[string]string, string) {
		return http.StatusOK, nil, nvdPage(1, vulnCVE("CVE-2024-0001")) + strings.Repeat(" ", 1024)
	})
	a := newTestAdapter(base)
	a.MaxRetries = 0
	a.Backoff = 5 * time.Millisecond

	_, err := a.Fetch(context.Background(), etl.Cursor{})
	if err == nil {
		t.Fatal("期望报错，实际返回 nil")
	}
	if !strings.Contains(err.Error(), "超过上限") {
		t.Fatalf("错误 = %v，期望包含「超过上限」", err)
	}
	// 2000 → 1000 → 500 → 250 → 200（下限），之后必须停手。
	if f.count() > 6 {
		t.Errorf("请求数 = %d，期望分页缩到下限后停止重试", f.count())
	}
}
