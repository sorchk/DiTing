// Package etl 实现数据源归一化与字段冲突合并（spec §6.4）。
//
// 本包只包含纯函数，不涉及数据库与网络访问；
// 具体实现见 merge.go（字段冲突合并规则）。
package etl
