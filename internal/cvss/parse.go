// Package cvss 实现 CVSS 向量串到基础分（base score）的解析与计算。
//
// 本包只实现 **CVSS v3.x** 的 base score：
// base score 有标准的闭式公式（CVSS v3.1 规范第 6 节），
// 同一向量串在任何实现下都应得到相同结果。
//
// 明确不支持 CVSS v4.0：v4 的 base score 由机器学习模型给出，
// 没有闭式公式。因此 v4 向量串只应被**原样保留**，不得臆造分数
// （调用方见 internal/etl/adapters/osv 的处理方式）。
package cvss

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

// Kind 表示向量串的版本。
type Kind string

const (
	// KindV3 是 CVSS v3.0 / v3.1 向量串。
	KindV3 Kind = "v3"
	// KindV4 是 CVSS v4.0 向量串（只保留，不计算分数）。
	KindV4 Kind = "v4"
)

// ParseKind 判断向量串属于哪个版本，并返回规范化后的向量串。
//
// 向量串形如 "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"。
// 允许带 "CVSS:3.0" 与 "CVSS:3.1" 两个 v3 小版本。
func ParseKind(vector string) (Kind, string, error) {
	v := strings.TrimSpace(vector)
	if v == "" {
		return "", "", fmt.Errorf("CVSS 向量串为空")
	}
	// 有些源在向量串前面带 "CVSS:3.1/" 之外的包装（例如 score 字段里的
	// "CVSS:3.1/..."），这里只做前缀识别，不改动其余部分。
	switch {
	case strings.HasPrefix(v, "CVSS:3.0/"), strings.HasPrefix(v, "CVSS:3.1/"):
		return KindV3, v, nil
	case strings.HasPrefix(v, "CVSS:4.0/"):
		return KindV4, v, nil
	case strings.HasPrefix(v, "CVSS:"):
		// 未知小版本：当作不支持，而不是猜一个版本。
		return "", v, fmt.Errorf("不支持的 CVSS 版本：%q", v)
	default:
		return "", v, fmt.Errorf("不是 CVSS 向量串：%q", v)
	}
}

// base 指标组：AV / AC / PR / UI / S / C / I / A。
//
// Temporal（E）与 Environmental（CR/IR/AR 等）**不参与** base score，
// 解析时忽略。
var baseMetrics = map[string]bool{
	"AV": true, "AC": true, "PR": true, "UI": true,
	"S": true, "C": true, "I": true, "A": true,
}

// 指标取值表（CVSS v3.1 规范附录 A）。
var (
	avValues    = map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
	acValues    = map[string]float64{"L": 0.77, "H": 0.44}
	prUnchanged = map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	prChanged   = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	uiValues    = map[string]float64{"N": 0.85, "R": 0.62}
	ciaValues   = map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
)

// ParseV3Vector 解析 CVSS v3.x 向量串，返回基础分与严重等级。
//
// severity 按分数区间给出：0.0 → "unknown"（本项目的严重等级集合没有 none 档）、
// 0.1–3.9 → "low"、4.0–6.9 → "medium"、7.0–8.9 → "high"、9.0–10.0 → "critical"。
//
// 以下情况返回错误：
//   - 向量串不是 CVSS v3.x；
//   - 缺少 Base 组任一必需指标；
//   - 指标取值不在规范允许的集合内；
//   - 数值计算出现非法值。
func ParseV3Vector(vector string) (score float64, severity string, err error) {
	kind, v, err := ParseKind(vector)
	if err != nil {
		return 0, "", err
	}
	if kind != KindV3 {
		return 0, "", fmt.Errorf("向量串不是 CVSS v3.x：%q", v)
	}

	parts := strings.Split(v, "/")
	metrics := make(map[string]string, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		key, val, ok := strings.Cut(p, ":")
		if !ok {
			return 0, "", fmt.Errorf("向量串片段格式非法：%q", p)
		}
		key = strings.ToUpper(strings.TrimSpace(key))
		val = strings.ToUpper(strings.TrimSpace(val))
		if !baseMetrics[key] {
			// Temporal / Environmental 指标组不参与 base score，直接忽略。
			continue
		}
		metrics[key] = val
	}

	for _, key := range []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"} {
		if metrics[key] == "" {
			return 0, "", fmt.Errorf("向量串缺少 Base 组指标 %s：%q", key, v)
		}
	}

	scopeChanged := metrics["S"] == "C"
	if metrics["S"] != "U" && metrics["S"] != "C" {
		return 0, "", fmt.Errorf("指标 S 取值非法：%q", metrics["S"])
	}

	av, ok := avValues[metrics["AV"]]
	if !ok {
		return 0, "", fmt.Errorf("指标 AV 取值非法：%q", metrics["AV"])
	}
	ac, ok := acValues[metrics["AC"]]
	if !ok {
		return 0, "", fmt.Errorf("指标 AC 取值非法：%q", metrics["AC"])
	}
	prTable := prUnchanged
	if scopeChanged {
		prTable = prChanged
	}
	pr, ok := prTable[metrics["PR"]]
	if !ok {
		return 0, "", fmt.Errorf("指标 PR 取值非法：%q", metrics["PR"])
	}
	ui, ok := uiValues[metrics["UI"]]
	if !ok {
		return 0, "", fmt.Errorf("指标 UI 取值非法：%q", metrics["UI"])
	}
	c, ok := ciaValues[metrics["C"]]
	if !ok {
		return 0, "", fmt.Errorf("指标 C 取值非法：%q", metrics["C"])
	}
	i, ok := ciaValues[metrics["I"]]
	if !ok {
		return 0, "", fmt.Errorf("指标 I 取值非法：%q", metrics["I"])
	}
	a, ok := ciaValues[metrics["A"]]
	if !ok {
		return 0, "", fmt.Errorf("指标 A 取值非法：%q", metrics["A"])
	}

	// ISS = 1 - [(1-C) × (1-I) × (1-A)]
	iss := 1 - ((1 - c) * (1 - i) * (1 - a))
	var impact float64
	if scopeChanged {
		// Impact = 7.52 × (ISS - 0.029) - 3.25 × (ISS - 0.02)^15
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		// Impact = 6.42 × ISS
		impact = 6.42 * iss
	}
	if impact <= 0 {
		return 0, "unknown", nil
	}

	// Exploitability = 8.22 × AV × AC × PR × UI
	exploitability := 8.22 * av * ac * pr * ui

	var raw float64
	if scopeChanged {
		raw = math.Min(1.08*(impact+exploitability), 10)
	} else {
		raw = math.Min(impact+exploitability, 10)
	}
	score = roundUp1(raw)
	return score, SeverityForScore(score), nil
}

// SeverityForScore 按基础分给出严重等级。
//
// 区间与 CVSS v3.1 规范一致，只是把 0.0 映射为 "unknown"
// （本项目的严重等级集合是 critical/high/medium/low/unknown，没有 none 档）。
func SeverityForScore(score float64) string {
	switch {
	case score <= 0:
		return "unknown"
	case score < 4.0:
		return "low"
	case score < 7.0:
		return "medium"
	case score < 9.0:
		return "high"
	default:
		return "critical"
	}
}

// roundUp1 按 CVSS 3.1 规范定义的向上取整（保留 1 位小数）。
//
// 规范定义：把输入乘 100000 取整；若结果是 10000 的整数倍则直接返回，
// 否则向上取到下一个 0.1。
func roundUp1(x float64) float64 {
	intInput := int(math.Round(x * 100000))
	if intInput%10000 == 0 {
		return float64(intInput) / 100000.0
	}
	return (math.Floor(float64(intInput)/10000) + 1) / 10.0
}

// ParseScore 从 "9.8" 这类字符串解析分数，用于把来源里的数值字段读成分数。
func ParseScore(s string) (float64, error) {
	v := strings.TrimSpace(s)
	if v == "" {
		return 0, fmt.Errorf("分数字符串为空")
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return 0, fmt.Errorf("分数字符串非法：%q", v)
	}
	return f, nil
}
