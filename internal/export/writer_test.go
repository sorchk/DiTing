package export

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"io"
	"strings"
	"testing"
)

// TestCSVSinkWritesHeaderAndRows CSV 输出要有 BOM、表头和数据行。
func TestCSVSinkWritesHeaderAndRows(t *testing.T) {
	var buf bytes.Buffer
	sink := NewCSVSink(&buf)

	cols := []Column{{Target: "漏洞编号", Field: FieldPublicID}, {Target: "等级", Field: FieldSeverity}}
	if err := sink.WriteHeader(cols); err != nil {
		t.Fatalf("写表头失败：%v", err)
	}
	if err := sink.WriteRow([]string{"CVE-2024-1234", "high"}); err != nil {
		t.Fatalf("写数据行失败：%v", err)
	}
	if err := sink.Close(); err != nil {
		t.Fatalf("收尾失败：%v", err)
	}

	raw := buf.Bytes()
	if len(raw) < 3 || !bytes.Equal(raw[:3], []byte{0xEF, 0xBB, 0xBF}) {
		t.Fatalf("CSV 缺少 UTF-8 BOM：% x", raw[:min(3, len(raw))])
	}

	reader := csv.NewReader(strings.NewReader(string(raw[3:])))
	records, err := reader.ReadAll()
	if err != nil {
		t.Fatalf("解析 CSV 失败：%v", err)
	}
	if len(records) != 2 {
		t.Fatalf("期望 2 行，实际 %d", len(records))
	}
	if records[0][0] != "漏洞编号" || records[0][1] != "等级" {
		t.Fatalf("表头不对：%+v", records[0])
	}
	if records[1][0] != "CVE-2024-1234" || records[1][1] != "high" {
		t.Fatalf("数据行不对：%+v", records[1])
	}
}

// TestXLSXSinkProducesWorkbook XLSX 输出要是一个能解压、能读到单元格的工作簿。
func TestXLSXSinkProducesWorkbook(t *testing.T) {
	var buf bytes.Buffer
	sink, err := NewXLSXSink(&buf)
	if err != nil {
		t.Fatalf("创建 Excel 输出失败：%v", err)
	}

	cols := []Column{{Target: "漏洞编号", Field: FieldPublicID}, {Target: "标题", Field: FieldTitle}}
	if err := sink.WriteHeader(cols); err != nil {
		t.Fatalf("写表头失败：%v", err)
	}
	if err := sink.WriteRow([]string{"CVE-2024-1234", "带 & 和 < 的标题"}); err != nil {
		t.Fatalf("写数据行失败：%v", err)
	}
	if err := sink.Close(); err != nil {
		t.Fatalf("收尾失败：%v", err)
	}

	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatalf("解压 Excel 失败：%v", err)
	}
	parts := map[string]string{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("打开 %s 失败：%v", f.Name, err)
		}
		body, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatalf("读取 %s 失败：%v", f.Name, err)
		}
		parts[f.Name] = string(body)
	}

	for _, name := range []string{"[Content_Types].xml", "_rels/.rels", "xl/workbook.xml", "xl/worksheets/sheet1.xml"} {
		if _, ok := parts[name]; !ok {
			t.Fatalf("Excel 包缺少部件 %s，现有部件：%v", name, parts)
		}
	}

	sheet := parts["xl/worksheets/sheet1.xml"]
	if !strings.Contains(sheet, "漏洞编号") {
		t.Fatalf("工作表缺少表头：%s", sheet)
	}
	if !strings.Contains(sheet, "CVE-2024-1234") {
		t.Fatalf("工作表缺少数据：%s", sheet)
	}
	// 特殊字符必须被转义，否则 Excel 打开会报 XML 错误。
	if !strings.Contains(sheet, "&amp;") || !strings.Contains(sheet, "&lt;") {
		t.Fatalf("特殊字符未转义：%s", sheet)
	}
	if strings.Contains(sheet, "带 & 和 < 的标题") {
		t.Fatalf("特殊字符未转义：%s", sheet)
	}
}

// TestXLSXColumnName 列名换算。
func TestXLSXColumnName(t *testing.T) {
	cases := map[int]string{0: "A", 1: "B", 25: "Z", 26: "AA", 27: "AB", 51: "AZ", 52: "BA"}
	for in, want := range cases {
		if got := xlsxColumnName(in); got != want {
			t.Fatalf("xlsxColumnName(%d) 期望 %q，实际 %q", in, want, got)
		}
	}
}

// TestNewSinkRejectsUnknownFormat 不支持的格式要报错。
func TestNewSinkRejectsUnknownFormat(t *testing.T) {
	if _, err := NewSink(&bytes.Buffer{}, "pdf"); err == nil {
		t.Fatalf("期望报错，实际 nil")
	}
	if _, err := NewSink(&bytes.Buffer{}, FormatCSV); err != nil {
		t.Fatalf("CSV 应当可用：%v", err)
	}
	if _, err := NewSink(&bytes.Buffer{}, FormatXLSX); err != nil {
		t.Fatalf("XLSX 应当可用：%v", err)
	}
}
