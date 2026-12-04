// Package domain 定义 ETL 归一化与检索层共用的领域模型。
//
// 该包只包含纯数据结构与纯函数，不依赖数据库、HTTP 或任何外部服务，
// 以便在各层（适配器、管线、检索）中复用同一套语义。
//
// 归一化约定：
//   - severity / status / primary_id 等受控字段一律经本包归一化后再比较与落库，
//     避免同一含义因大小写或来源格式不同而产生重复记录；
//   - 受影响产品的 version_range_raw 缺省时回填兜底键，
//     使内存去重键与数据库 UNIQUE (vulnerability_id, source, vendor, product, version_range_raw) 口径一致；
//   - vendor / product 归一化为小写、alias 归一化为小写并折叠内部空白，
//     与数据库的归一化列口径一致。
package domain
