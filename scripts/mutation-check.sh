#!/bin/bash
# 变异验证脚本：确认测试能真正抓住语义变更（不是摆设）。
# 用法：bash scripts/mutation-check.sh
# 每条变异会被应用、跑对应包测试、然后自动还原。
set -u
cd /home/sorc/workspaces/DiTing || exit 1
source .toolchain/env.sh
set -a; . ./.env; set +a
run_mut() {
  local name="$1" file="$2" from="$3" to="$4" pkg="$5"
  cp "$file" .mutbak.tmp
  python3 - "$file" "$from" "$to" <<'PY'
import sys
p,frm,to=sys.argv[1],sys.argv[2],sys.argv[3]
s=open(p).read()
if frm not in s:
    print("MUTATION-TARGET-NOT-FOUND"); sys.exit(3)
open(p,'w').write(s.replace(frm,to,1))
PY
  if [ $? -ne 0 ]; then echo "SKIP  $name (目标未找到)"; cp .mutbak.tmp "$file"; return; fi
  if go test "$pkg" -count=1 >/dev/null 2>&1; then
    echo "SURVIVED  $name"
  else
    echo "CAUGHT    $name"
  fi
  cp .mutbak.tmp "$file"
}
OSV=internal/etl/adapters/osv/parse.go
run_mut "OSV: SEMVER 区间不再按 semver 处理" $OSV 'case "ECOSYSTEM", "SEMVER":' 'case "ECOSYSTEM":' ./internal/etl/adapters/osv/
run_mut "OSV: ranges 区间不再标 semver" $OSV 'kind = domain.NormalizeRangeKind("semver")' 'kind = domain.NormalizeRangeKind("unknown")' ./internal/etl/adapters/osv/
run_mut "OSV: 不再优先取 database_specific.severity" $OSV 'sev := domain.Severity(domain.NormalizeSeverity(a.DatabaseSpecific.Severity))' 'sev := domain.Severity(domain.NormalizeSeverity(""))' ./internal/etl/adapters/osv/
run_mut "OSV: primary 不再取首个 CVE 别名" $OSV 'if strings.HasPrefix(strings.ToUpper(alias), "CVE-") {' 'if false {' ./internal/etl/adapters/osv/
run_mut "OSV: withdrawn 不再标记为 withdrawn" $OSV 'status = domain.Status(domain.NormalizeStatus("withdrawn"))' 'status = domain.Status(domain.NormalizeStatus("active"))' ./internal/etl/adapters/osv/
run_mut "OSV: ranges 优先改为 versions 优先" $OSV 'if !usedRange {' 'if true {' ./internal/etl/adapters/osv/
CVSS=internal/cvss/parse.go
run_mut "CVSS: SeverityForScore 高危阈值 7.0 改 7.5" $CVSS 'case score < 7.0:' 'case score < 7.5:' ./internal/cvss/
run_mut "CVSS: SeverityForScore 中危阈值 4.0 改 3.5" $CVSS 'case score < 4.0:' 'case score < 3.5:' ./internal/cvss/
run_mut "CVSS: SeverityForScore 低危阈值 4.0 改 4.5" $CVSS 'case score < 4.0:' 'case score < 4.5:' ./internal/cvss/
run_mut "CVSS: roundUp1 改为向下取整" $CVSS 'return (math.Floor(float64(intInput)/10000) + 1) / 10.0' 'return math.Floor(float64(intInput)/10000) / 10.0' ./internal/cvss/
run_mut "CVSS: 0 分不再回落 unknown" $CVSS 'case score <= 0:' 'case score < 0:' ./internal/cvss/
rm -f .mutbak.tmp
