package main

import (
	"strings"
	"testing"
)

// setupSyncEnv 准备 sync 子命令依赖的环境变量。
//
// 只做参数校验类的测试：不真正发起抓取，因此不需要连上任何来源。
func setupSyncEnv(t *testing.T) {
	t.Helper()

	t.Setenv("DATABASE_URL", "postgres://diting@127.0.0.1:5432/diting_test")
	t.Setenv("OTP_ENCRYPTION_KEY", strings.Repeat("ab", 32))
	t.Setenv("PUBLIC_ORIGIN", "http://127.0.0.1:8080")
	t.Setenv("WEBAUTHN_RP_ORIGIN", "http://127.0.0.1:8080")
}

// TestRunSync_UnknownSource 未知来源名必须报错，不能静默什么都不做。
func TestRunSync_UnknownSource(t *testing.T) {
	setupSyncEnv(t)

	err := runSync([]string{"--source", "nope"})
	if err == nil {
		t.Fatal("未知来源应返回错误")
	}
	if !strings.Contains(err.Error(), "未知的 ETL 来源") {
		t.Fatalf("错误信息应指出来源未知，实际：%v", err)
	}
}

// TestRunSync_CNNVDNotAutoSync cnnvd 是手工导入来源，不该进自动同步队列。
func TestRunSync_CNNVDNotAutoSync(t *testing.T) {
	setupSyncEnv(t)

	err := runSync([]string{"--source", "cnnvd"})
	if err == nil {
		t.Fatal("cnnvd 不应参与自动同步，应返回错误")
	}
	if !strings.Contains(err.Error(), "diting import cnnvd") {
		t.Fatalf("错误信息应指向手工导入命令，实际：%v", err)
	}
}

// TestRunSync_RemoteRefused 远程库未显式确认时应拒绝。
func TestRunSync_RemoteRefused(t *testing.T) {
	setupSyncEnv(t)
	t.Setenv("DATABASE_URL", "postgres://diting@db.example.com:5432/diting_test")

	err := runSync([]string{"--source", "osv"})
	if err == nil {
		t.Fatal("远程库未加 --allow-remote 时应拒绝")
	}
	if !strings.Contains(err.Error(), "--allow-remote") {
		t.Fatalf("错误信息应提示 --allow-remote，实际：%v", err)
	}
}

// TestRunSync_EmptyEcosystems 生态参数解析后为空时报错。
func TestRunSync_EmptyEcosystems(t *testing.T) {
	setupSyncEnv(t)

	err := runSync([]string{"--source", "osv", "--ecosystems", " , "})
	if err == nil {
		t.Fatal("生态列表为空时应返回错误")
	}
	if !strings.Contains(err.Error(), "--ecosystems") {
		t.Fatalf("错误信息应指出 --ecosystems 有问题，实际：%v", err)
	}
}

// TestSyncUsageTextMentionedInHelp 帮助里要能看到 sync 子命令。
func TestSyncUsageTextMentionedInHelp(t *testing.T) {
	if !strings.Contains(usageText, "diting sync") {
		t.Fatal("总帮助里应包含 sync 子命令")
	}
}
