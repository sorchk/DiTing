#!/usr/bin/env bash
# 触发 GitHub Actions 的发布工作流（.github/workflows/release.yml）。
#
# 用法：
#   ./scripts/release.sh                # 交互式选择标签
#   ./scripts/release.sh v0.7.3         # 直接指定标签
#   ./scripts/release.sh --dry-run      # 演练：只打印将要创建/删除的内容
#   ./scripts/release.sh --draft        # 先建草稿，人工确认后再发布
#   ./scripts/release.sh --prune-tags   # 清理旧发布时同时删除对应标签
#   KEEP=5 ./scripts/release.sh         # 保留最近 5 个发布（默认 3）
#
# 环境变量：
#   REPO=sorchk/DiTing   WORKFLOW=release.yml   KEEP=3

set -euo pipefail

REPO="${REPO:-sorchk/DiTing}"
WORKFLOW="${WORKFLOW:-release.yml}"
KEEP="${KEEP:-3}"

TAG=""
DRAFT="false"
DRY_RUN="false"
PRUNE_TAGS="false"

usage() {
  # 只打印文件头部的注释说明，遇到第一行非注释就停。
  awk 'NR>1 && /^#/ { sub(/^# ?/, ""); print; next } NR>1 { exit }' "$0"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --draft) DRAFT="true"; shift ;;
    --dry-run) DRY_RUN="true"; shift ;;
    --prune-tags) PRUNE_TAGS="true"; shift ;;
    -h | --help) usage; exit 0 ;;
    -*) echo "未知参数：$1" >&2; usage >&2; exit 1 ;;
    *) TAG="$1"; shift ;;
  esac
done

command -v gh >/dev/null 2>&1 || {
  echo "需要 gh CLI：https://cli.github.com" >&2
  exit 1
}

# 没指定标签就列出来让人选。Actions 页面上的输入框只能手输，
# 交互式列表在这里补上「选」的体验。
if [ -z "$TAG" ]; then
  mapfile -t TAGS < <(gh api "repos/${REPO}/tags" --paginate --jq '.[].name' | grep -E '^v[0-9]' || true)
  if [ "${#TAGS[@]}" -eq 0 ]; then
    echo "仓库 ${REPO} 里没有可用标签" >&2
    exit 1
  fi
  echo "请选择要发布的标签："
  i=1
  for t in "${TAGS[@]}"; do
    printf '  %2d) %s\n' "$i" "$t"
    i=$((i + 1))
  done
  printf '输入序号（直接回车取第 1 个，即 %s）：' "${TAGS[0]}"
  read -r choice
  choice="${choice:-1}"
  if ! [[ "$choice" =~ ^[0-9]+$ ]] || [ "$choice" -lt 1 ] || [ "$choice" -gt "${#TAGS[@]}" ]; then
    echo "无效选择：${choice}" >&2
    exit 1
  fi
  TAG="${TAGS[$((choice - 1))]}"
fi

echo
echo "即将触发发布工作流："
echo "  仓库      ${REPO}"
echo "  工作流    ${WORKFLOW}"
echo "  标签      ${TAG}"
echo "  保留发布  ${KEEP}"
echo "  草稿      ${DRAFT}"
echo "  演练      ${DRY_RUN}"
echo "  删旧标签  ${PRUNE_TAGS}"
echo

gh workflow run "$WORKFLOW" -R "$REPO" \
  -f "tag=${TAG}" \
  -f "keep=${KEEP}" \
  -f "draft=${DRAFT}" \
  -f "dry_run=${DRY_RUN}" \
  -f "prune_tags=${PRUNE_TAGS}"

echo "已触发。查看进度："
echo "  gh run list -R ${REPO} --workflow ${WORKFLOW} -L 1"
echo "  gh run watch -R ${REPO} --workflow ${WORKFLOW}"
