package waf

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

// vector 是从站点挑战脚本（真实混淆 JS）导出的对拍向量。
type vector struct {
	URL     string `json:"url"`
	Signed  string `json:"signed"`
	Payload string `json:"payload"`
}

// loadVectors 读取对拍向量。
func loadVectors(t *testing.T) []vector {
	t.Helper()
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatalf("读取向量文件失败：%v", err)
	}
	var out []vector
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("解析向量文件失败：%v", err)
	}
	if len(out) == 0 {
		t.Fatal("向量文件是空的")
	}
	return out
}

// TestSignAgainstChallengeScript 用站点挑战脚本自身的输出校验签名实现。
func TestSignAgainstChallengeScript(t *testing.T) {
	vectors := loadVectors(t)
	fixed := time.UnixMilli(1700000000000)

	signedCount, uuCount := 0, 0
	for _, v := range vectors {
		if v.Payload != "" {
			// 纯载荷：校验 uu 编码器。
			got := uuEncode(v.Payload)
			if got != v.Signed {
				t.Fatalf("uu 编码不一致：\n载荷 %q\n期望 %q\n实际 %q", v.Payload, v.Signed, got)
			}
			uuCount++
			continue
		}
		got, err := Sign(v.URL, fixed)
		if err != nil {
			t.Fatalf("签名失败（%s）：%v", v.URL, err)
		}
		if got != v.Signed {
			t.Fatalf("签名不一致：\nURL %q\n期望 %q\n实际 %q", v.URL, v.Signed, got)
		}
		signedCount++
	}
	if signedCount == 0 || uuCount == 0 {
		t.Fatalf("对拍样本异常：签名 %d 条、uu %d 条", signedCount, uuCount)
	}
	t.Logf("对拍通过：签名 %d 条、uu 编码 %d 条", signedCount, uuCount)
}

// TestSigHashKnownValue 校验已知哈希值。
func TestSigHashKnownValue(t *testing.T) {
	if got := SigHash("https://avd.aliyun.com/nonvd/list?page=2"); got != -230896004 {
		t.Fatalf("哈希值不对：期望 -230896004，实际 %d", got)
	}
}

// TestParamName 校验参数名。
func TestParamName(t *testing.T) {
	if got := ParamName("avd.aliyun.com"); got != "timestamp__1384" {
		t.Fatalf("参数名不对：期望 timestamp__1384，实际 %s", got)
	}
}

// TestSignRejectsBadURL 校验非法输入。
func TestSignRejectsBadURL(t *testing.T) {
	if _, err := Sign("not-a-url", time.Now()); err == nil {
		t.Fatal("非法 URL 应当报错")
	}
}
