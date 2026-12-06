# 检索性能实测（HNSW）

本文记录语义检索（pgvector + HNSW）在**真实库**上的延迟与召回质量实测数据，作为 M2-07 的验收依据，也是后续调参与容量规划的基准。

## 1. 测试环境

| 项 | 值 |
| --- | --- |
| 数据规模 | 漏洞 680,436 条，已向量化 680,433 条（全量回填完成） |
| 向量模型 | bge-m3，1024 维 float4 |
| 索引 | `idx_vuln_embedding`（HNSW，`vector_cosine_ops`，m=16，ef_construction=64） |
| 索引体积 | 5.15 GB |
| 向量列体积 | 2.60 GB |
| 测试代码 | `internal/search/bench/hnsw_bench_test.go`（build tag `hnswbench`） |

复现命令：

```bash
export PATH="$PWD/.toolchain/go/bin:$PATH" GOCACHE=/tmp/gocache
set -a && . ./.env && set +a
go test -tags hnswbench -run TestHNSWBenchmark ./internal/search/bench/ -v -timeout 30m
```

测试用 10 条真实检索词（nginx 缓冲区溢出、OpenSSL 远程代码执行、kubernetes 权限提升、WordPress 插件 SQL 注入、Fortinet 认证绕过、log4j 远程代码执行、Apache 反序列化漏洞、泛微 OA 文件上传、CVE-2021-44228、docker 容器逃逸）向量化后做检索。

## 2. 延迟分布

近似检索（`ORDER BY embedding <=> $1::vector LIMIT 50`），每档重复 20 次：

| ef_search | P50 | P95 | P99 | 最大 | 平均 |
| --- | --- | --- | --- | --- | --- |
| 40 | 4.2 ms | 13.0 ms | 28.7 ms | 44.1 ms | 5.2 ms |
| 100 | 6.1 ms | 16.6 ms | 52.1 ms | 58.9 ms | 7.5 ms |
| 200 | 8.6 ms | 42.9 ms | 91.9 ms | 92.0 ms | 11.5 ms |

## 3. 暴力精确检索对照

关闭索引扫描（`SET enable_indexscan=off; SET enable_bitmapscan=off`）后做全表精确近邻：

| 查询 | 耗时 |
| --- | --- |
| nginx 缓冲区溢出 | 16506.1 ms |
| OpenSSL 远程代码执行 | 8976.1 ms |
| kubernetes 权限提升 | 8843.5 ms |
| WordPress 插件 SQL 注入 | 8690.0 ms |
| Fortinet 认证绕过 | 8740.1 ms |
| log4j 远程代码执行 | 8876.9 ms |
| Apache 反序列化漏洞 | 8712.2 ms |
| 泛微 OA 文件上传 | 8461.8 ms |
| CVE-2021-44228 | 8567.2 ms |
| docker 容器逃逸 | 8873.1 ms |

精确检索约 **8.5–16.5 秒**，HNSW 近似检索快约三个数量级。

## 4. 召回质量

近似结果与暴力结果的交集比例：

| ef_search | recall@10 | recall@50 |
| --- | --- | --- |
| 40 | 0.800 | 0.607 |
| 100 | 1.000 | 0.750 |
| 200 | 1.000 | 0.822 |

## 5. 结论与取值

- 默认的 `hnsw.ef_search = 40` 下 recall@50 只有 0.607，语义召回会漏掉一批真邻居。
- 检索层显式设 `hnsw.ef_search = 100`（见 `internal/search/semantic.go` 的 `semanticEfSearch`）：recall@10 提到 1.000、recall@50 提到 0.750，代价是 P95 从 13 ms 升到 16.6 ms。
- 该取值远低于 M2 的 P95 ≤ 800 ms 验收线（结构化检索路径本身已稳定在 263 ms，见设计文档 R15）。
- 若后续语料继续增长、召回仍不够，可再上调到 200（recall@50 0.822），但 P95 会翻到 43 ms。

## 6. 全量回填耗时

| 项 | 值 |
| --- | --- |
| 回填条数 | 680,436 |
| 耗时 | 5 小时 18 分 |
| 平均吞吐 | 约 24 条/秒 |
| 参数 | 批量 4 条/请求、8 并发、失败退避 15s、最多重试 10 次 |

回填期间上游向量服务偶发 503，因此把批量从 32 降到 4、把并发设为 8，吞吐反而稳定（早期批量 32 的跑法失败率明显更高）。

## 7. 已知限制

- 实测在一台机器、一份真实数据上完成，未做多副本/并发写入下的对照。
- 召回参照系是「暴力精确近邻」，不是「人工标注的相关结果」，因此 recall 反映的是近似误差，不代表业务相关性。
