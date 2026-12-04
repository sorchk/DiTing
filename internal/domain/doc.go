// Package domain 定义 ETL 归一化与检索层共用的领域模型。
//
// 该包只包含纯数据结构与纯函数，不依赖数据库、HTTP 或任何外部服务，
// 以便在各层（适配器、管线、检索）中复用同一套语义。
//
// 归一化约定：
//   - severity / status / primary_id 等受控字段一律经本包归一化后再比较与落库，
//     避免同一含义因大小写或来源格式不同而产生重复记录；
//   - 受影响产品的 version_range_raw 缺省时回填兜底键（固定 7 段：
//     version_start|version_end|version_exact|last_affected|range_kind|start_exclusive|end_inclusive，
//     7 段全空时为 unspecified），
//     使内存去重键与数据库 UNIQUE (vulnerability_id, source, vendor, product, version_range_raw) 口径一致；
//   - vendor / product 归一化为小写，
//     alias 归一化为「小写 + 去掉全部空白与分隔符」
//     （"Apache HTTP Server" / "apache-http-server" 同归一为 "apachehttpserver"），
//     与数据库 product_aliases.alias_norm 列的归一化口径一致；
//     归一后为空串表示该别名不可用，由调用方跳过。
package domain
