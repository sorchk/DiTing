package main

import "testing"

// TestDescribeDatabaseTarget_LocalAndRemote 覆盖迁移目标的主机与库名解析，
// 以及本机 / 远程判定。
func TestDescribeDatabaseTarget_LocalAndRemote(t *testing.T) {
	cases := []struct {
		name     string
		dsn      string
		wantHost string
		wantDB   string
		wantLoc  bool
	}{
		{"回环地址", "postgres://u:p@127.0.0.1:5432/diting", "127.0.0.1", "diting", true},
		{"localhost", "postgres://u:p@localhost:5432/diting", "localhost", "diting", true},
		{"IPv6 回环", "postgres://u:p@[::1]:5432/diting", "::1", "diting", true},
		{"127 网段", "postgres://u:p@127.0.0.5:5432/diting", "127.0.0.5", "diting", true},
		{"远程主机", "postgres://u:p@192.0.2.10:5432/diting", "192.0.2.10", "diting", false},
		{"远程域名", "postgres://u:p@db.example.com:5432/diting", "db.example.com", "diting", false},
		{"缺库名", "postgres://u:p@db.example.com:5432/", "db.example.com", "(默认库)", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := describeDatabaseTarget(tc.dsn)
			if err != nil {
				t.Fatalf("describeDatabaseTarget(%q) 返回错误：%v", tc.dsn, err)
			}
			if got.host != tc.wantHost {
				t.Errorf("主机 = %q，期望 %q", got.host, tc.wantHost)
			}
			if got.dbName != tc.wantDB {
				t.Errorf("库名 = %q，期望 %q", got.dbName, tc.wantDB)
			}
			if got.local != tc.wantLoc {
				t.Errorf("本机判定 = %t，期望 %t", got.local, tc.wantLoc)
			}
		})
	}
}

// TestDescribeDatabaseTarget_InvalidDSN 保证非法连接串返回错误而不是 panic。
func TestDescribeDatabaseTarget_InvalidDSN(t *testing.T) {
	if _, err := describeDatabaseTarget("://bad-url"); err == nil {
		t.Fatal("非法连接串应返回错误")
	}
}

// TestIsLocalHost 单独覆盖回环判定，避免以后把远程主机误判为本机。
func TestIsLocalHost(t *testing.T) {
	local := []string{"", "localhost", "127.0.0.1", "127.0.0.53", "::1"}
	remote := []string{"192.0.2.10", "10.0.0.1", "db.example.com", "128.0.0.1"}
	for _, h := range local {
		if !isLocalHost(h) {
			t.Errorf("isLocalHost(%q) = false，期望 true", h)
		}
	}
	for _, h := range remote {
		if isLocalHost(h) {
			t.Errorf("isLocalHost(%q) = true，期望 false", h)
		}
	}
}
