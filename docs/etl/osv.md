# OSV 数据源说明

OSV（开源漏洞数据库）以生态包为单位批量发布 advisory，覆盖 npm、PyPI、Go、Maven、Debian、Alpine 等生态。谛听用它补齐"包名 → 漏洞"的映射，这是 NVD 覆盖最弱的部分。

## 生态包

```
GET https://storage.googleapis.com/osv-vulnerabilities/<生态>/all.zip
```

实测体积（2026-12-04）：npm ≈223MB、PyPI ≈39MB、Go ≈13MB、Maven ≈11MB、Debian ≈90MB、Alpine ≈10MB，合计约 386MB。

- zip 内是每个 advisory 一个 JSON 文件。
- **没有增量接口**，所以每次靠 `ETag` / `If-None-Match` 判断是否变化；命中 304 就跳过该生态（返回空批次并保留 ETag）。
- 单个生态下载或解析失败只跳过该生态，不影响其它生态；失败计入 `failed_ids`。

## 生态列表

由 `ETL_OSV_ECOSYSTEMS` 配置，默认 `npm,pypi,go,maven,debian,alpine`。

## 字段映射

| OSV 字段 | 谛听字段 |
| --- | --- |
| `id` | `source_id` |
| `aliases` 里的首个 CVE 别名 | `primary_id`（经 `NormalizePrimaryID` 归一） |
| `aliases` 里的其它别名 | 转成 `https://nvd.nist.gov/vuln/detail/<别名>` 进 `ref_urls` |
| `summary` | `title` |
| `details` | `description` |
| `published` / `modified` | `published_at` / `modified_at` |
| `withdrawn` 非空 | `status = withdrawn` |
| `database_specific.severity`（大写） | `severity`（优先） |
| `severity[]` 的 CVSS 向量串 | 用 `internal/cvss` 补出 `cvss_v3_score` / `cvss_v3_vector` |
| `database_specific.cwe_ids[]` | `cwe_ids` |
| `affected[].package.name` | `affected_products.product`（归一后） |
| `affected[].package.ecosystem` | `affected_products.ecosystem` |
| `affected[].ranges[]` | 版本区间（优先） |
| `affected[].versions[]` | 精确版本（ranges 缺失时） |

## 身份口径

- 优先取 `aliases` 里的首个 CVE 别名作为 `primary_id`；
- 没有 CVE 别名时回落用自身 id —— GHSA-、OSV- 以及生态自身的编号（GO-、PYSEC-、RUSTSEC-、DSA-、ALSA-、USN-、RHSA- 等）本身就是**全局唯一公开编号**，可直接作为漏洞身份。

## 版本区间

- `ranges[].type` 实测取值是 `ECOSYSTEM`（另有 `SEMVER`、`GIT`）。
- `ECOSYSTEM` / `SEMVER` → `range_kind=semver`，`events` 里的 `introduced` / `fixed` / `last_affected` 映射到 `version_start` / `version_end` / `last_affected`。
- `GIT` → `range_kind=unknown`（提交区间无法用版本号比较，因此**不做版本过滤**，宁可多列也不误杀）。
- **ranges 优先**：只有当 advisory 没有 `ranges` 时，才用 `versions[]` 逐条生成 `version_exact` 记录。

## 严重等级

- `database_specific.severity` 是大写字符串（`CRITICAL` / `HIGH` / …），经 `domain.NormalizeSeverity` 归一。
- `severity[]` 里只有 CVSS **向量串**、没有分数，需要自己算：v3.x 按规范公式算 base score，v4 没有闭式公式（分数由模型给出）→ **v4 只保留向量串，分数留空**。
- 两者都没有时严重等级为 `unknown`（**0 分映射为 `unknown` 而不是 `low`**）。

## 厂商字段

OSV 不提供厂商，`vendor` 写**空字符串**（不能写 NULL —— `affected_products` 的唯一键含 vendor，写 NULL 会让唯一约束失效、进而丢行）。
