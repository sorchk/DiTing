// 展示层格式化与文案映射。
//
// 后端返回的枚举值是英文小写（severity/status/version_match），
// 这里集中做中文文案与样式映射，页面只引用本文件，避免各页面各写一套。

/** 严重等级文案。 */
export const SEVERITY_LABELS: Record<string, string> = {
  critical: "严重",
  high: "高危",
  medium: "中危",
  low: "低危",
  unknown: "未知",
};

/** 严重等级样式。 */
export const SEVERITY_CLASSES: Record<string, string> = {
  critical: "bg-red-500/15 text-red-600 dark:text-red-400",
  high: "bg-orange-500/15 text-orange-600 dark:text-orange-400",
  medium: "bg-amber-500/15 text-amber-700 dark:text-amber-400",
  low: "bg-sky-500/15 text-sky-600 dark:text-sky-400",
  unknown: "bg-muted text-muted-foreground",
};

/** 漏洞状态文案。 */
export const STATUS_LABELS: Record<string, string> = {
  active: "有效",
  withdrawn: "已撤回",
  rejected: "已拒绝",
};

/** 版本匹配结果文案。 */
export const VERSION_MATCH_LABELS: Record<string, string> = {
  exact: "版本命中",
  range: "版本区间命中",
  unknown: "版本未能校验",
  none: "版本不匹配",
};

/** 版本匹配样式。 */
export const VERSION_MATCH_CLASSES: Record<string, string> = {
  exact: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400",
  range: "bg-teal-500/15 text-teal-600 dark:text-teal-400",
  unknown: "bg-amber-500/15 text-amber-700 dark:text-amber-400",
  none: "bg-muted text-muted-foreground",
};

/** 增强状态文案。 */
export const ENHANCEMENT_STATUS_LABELS: Record<string, string> = {
  none: "未启用增强",
};

/** 取文案，未知取值回退到原值。 */
export function labelOf(map: Record<string, string>, key: string): string {
  return map[key] ?? key;
}

/** 把 ISO 时间字符串格式化为本地日期时间；无法解析时返回原值。 */
export function formatDateTime(value?: string | null): string {
  if (!value) return "-";
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return value;
  return new Intl.DateTimeFormat("zh-CN", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  }).format(parsed);
}

/** CVSS 分数展示，缺省显示为短横线。 */
export function formatCvss(score?: number | null): string {
  if (score === null || score === undefined) return "-";
  return score.toFixed(1);
}
