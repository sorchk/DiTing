// 数据源详情页地址映射。
//
// 一条漏洞可能同时挂在多个来源下（nvd / cvelistv5 / osv / avd / cnnvd …），
// 源内编号只有配合来源名才能定位到对应的详情页——同一个 CVE 编号在 NVD 和
// 阿里云漏洞库下是两个不同的页面。前端据此把编号渲染成可点击链接，
// 实现"从 CVE 钻到 AVD 详情"和"从 AVD 钻回 CVE 详情"的双向跳转。
//
// 对应后端：internal/search/service.go 的 SourceRef（来源名 + 源内编号）。

/** 各来源的详情页构造函数。 */
const SOURCE_DETAIL_URLS: Record<string, (id: string) => string> = {
  // 阿里云漏洞库：详情页用查询参数传 AVD 编号。
  avd: (id) => `https://avd.aliyun.com/detail?id=${encodeURIComponent(id)}`,
  // NVD：CVE 编号详情页。
  nvd: (id) => `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}`,
  // CVE 官方记录（CVE 编号的权威页）。
  cvelistv5: (id) => `https://www.cve.org/CVERecord?id=${encodeURIComponent(id)}`,
  // OSV：GHSA 等编号详情页。
  osv: (id) => `https://osv.dev/vulnerability/${encodeURIComponent(id)}`,
};

/** 主编号前缀对应的详情页（与漏洞的主编号体系对应）。 */
const PRIMARY_ID_URLS: { prefix: string; build: (id: string) => string }[] = [
  { prefix: "CVE-", build: (id) => `https://www.cve.org/CVERecord?id=${encodeURIComponent(id)}` },
  { prefix: "AVD-", build: (id) => `https://avd.aliyun.com/detail?id=${encodeURIComponent(id)}` },
  { prefix: "GHSA-", build: (id) => `https://osv.dev/vulnerability/${encodeURIComponent(id)}` },
];

/** 来源名（用于界面展示）。 */
export const SOURCE_LABELS: Record<string, string> = {
  avd: "阿里云漏洞库",
  nvd: "NVD",
  cvelistv5: "CVE 官方",
  osv: "OSV",
  cnnvd: "CNNVD",
  cnvd: "CNVD",
};

/**
 * 某个来源下编号对应的详情页地址。
 *
 * 没有对应详情页的来源（cnnvd / cnvd 之类按编号拼不出稳定链接）返回 null，
 * 调用方据此渲染成不可点击的徽章。
 */
export function sourceDetailUrl(source: string, sourceId: string): string | null {
  if (!source || !sourceId) return null;
  const build = SOURCE_DETAIL_URLS[source.toLowerCase()];
  if (!build) return null;
  return build(sourceId);
}

/** 主编号对应的详情页地址；不是已知编号体系时返回 null。 */
export function primaryIdUrl(primaryId: string): string | null {
  if (!primaryId) return null;
  for (const item of PRIMARY_ID_URLS) {
    if (primaryId.toUpperCase().startsWith(item.prefix)) {
      return item.build(primaryId);
    }
  }
  return null;
}

/** 来源的展示名（未知来源直接显示来源名本身）。 */
export function sourceLabel(source: string): string {
  return SOURCE_LABELS[source.toLowerCase()] ?? source;
}

/**
 * 过滤出可安全跳转的参考链接。
 *
 * 只保留 http/https，避免把 javascript: 之类的地址渲染成可点击链接。
 */
export function safeRefUrls(urls: string[] | undefined | null): string[] {
  if (!urls || urls.length === 0) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of urls) {
    const url = raw?.trim();
    if (!url) continue;
    if (!/^https?:\/\//i.test(url)) continue;
    if (seen.has(url)) continue;
    seen.add(url);
    out.push(url);
  }
  return out;
}
