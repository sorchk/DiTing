package export

import (
	"archive/zip"
	"encoding/csv"
	"encoding/xml"
	"fmt"
	"io"
	"strings"
)

// 输出格式。
const (
	// FormatCSV CSV 文本。
	FormatCSV = "csv"
	// FormatXLSX Excel 工作簿（单表）。
	FormatXLSX = "xlsx"
)

// Sink 是导出输出目标：先写表头，再逐行写数据，最后 Close。
//
// 输出必须支持流式（单次最多 5 万行，不能一次性拼成一个大字符串）。
type Sink interface {
	WriteHeader(cols []Column) error
	WriteRow(values []string) error
	Close() error
}

// NewSink 按格式创建输出目标。
func NewSink(w io.Writer, format string) (Sink, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", FormatCSV:
		return NewCSVSink(w), nil
	case FormatXLSX:
		return NewXLSXSink(w)
	default:
		return nil, fmt.Errorf("不支持的导出格式 %q", format)
	}
}

// csvBOM 是 UTF-8 BOM。
//
// Excel 双击打开无 BOM 的 CSV 会把中文按本地编码解析成乱码，
// 合规导出几乎必然在 Excel 里被人打开，所以这里默认写 BOM。
var csvBOM = []byte{0xEF, 0xBB, 0xBF}

// CSVSink 把行写成 CSV。
type CSVSink struct {
	w      io.Writer
	cw     *csv.Writer
	header bool
}

// NewCSVSink 创建 CSV 输出目标。
func NewCSVSink(w io.Writer) *CSVSink {
	return &CSVSink{w: w, cw: csv.NewWriter(w)}
}

// WriteHeader 写表头（带 UTF-8 BOM）。
func (s *CSVSink) WriteHeader(cols []Column) error {
	if _, err := s.w.Write(csvBOM); err != nil {
		return fmt.Errorf("写入 CSV 失败：%w", err)
	}
	values := make([]string, 0, len(cols))
	for _, c := range cols {
		values = append(values, c.Target)
	}
	return s.writeRow(values)
}

// WriteRow 写一行数据。
func (s *CSVSink) WriteRow(values []string) error {
	return s.writeRow(values)
}

// writeRow 实际写一行。
func (s *CSVSink) writeRow(values []string) error {
	if err := s.cw.Write(values); err != nil {
		return fmt.Errorf("写入 CSV 失败：%w", err)
	}
	s.cw.Flush()
	if err := s.cw.Error(); err != nil {
		return fmt.Errorf("写入 CSV 失败：%w", err)
	}
	return nil
}

// Close 收尾。
func (s *CSVSink) Close() error {
	s.cw.Flush()
	if err := s.cw.Error(); err != nil {
		return fmt.Errorf("写入 CSV 失败：%w", err)
	}
	return nil
}

// XLSXSink 把行写成 Excel 工作簿（单表，内联字符串）。
//
// 刻意不引第三方 Excel 库：后端依赖要保持极少，
// 而且合规导出只需要「单表 + 纯文本单元格」这一种形态，
// 用 archive/zip + 最小 OOXML 足够，也避免了依赖带来的供应链面。
type XLSXSink struct {
	zw     *zip.Writer
	sheet  io.Writer
	rowNum int
	closed bool
}

// NewXLSXSink 创建 Excel 输出目标。
func NewXLSXSink(w io.Writer) (*XLSXSink, error) {
	zw := zip.NewWriter(w)
	s := &XLSXSink{zw: zw}
	if err := s.writeStaticParts(); err != nil {
		return nil, err
	}
	sheet, err := zw.Create("xl/worksheets/sheet1.xml")
	if err != nil {
		return nil, fmt.Errorf("写入 Excel 失败：%w", err)
	}
	s.sheet = sheet
	if _, err := io.WriteString(s.sheet, xlsxSheetHeader); err != nil {
		return nil, fmt.Errorf("写入 Excel 失败：%w", err)
	}
	return s, nil
}

// writeStaticParts 写入与数据无关的 OOXML 部件。
func (s *XLSXSink) writeStaticParts() error {
	parts := map[string]string{
		"[Content_Types].xml":        xlsxContentTypes,
		"_rels/.rels":                xlsxRootRels,
		"xl/workbook.xml":            xlsxWorkbook,
		"xl/_rels/workbook.xml.rels": xlsxWorkbookRels,
	}
	// map 迭代顺序不定，但每个部件独立，顺序不影响结果；
	// 仍固定成有序写入，便于排查问题时对照标准包结构。
	for _, name := range []string{"[Content_Types].xml", "_rels/.rels", "xl/workbook.xml", "xl/_rels/workbook.xml.rels"} {
		f, err := s.zw.Create(name)
		if err != nil {
			return fmt.Errorf("写入 Excel 失败：%w", err)
		}
		if _, err := io.WriteString(f, parts[name]); err != nil {
			return fmt.Errorf("写入 Excel 失败：%w", err)
		}
	}
	return nil
}

// WriteHeader 写表头行。
func (s *XLSXSink) WriteHeader(cols []Column) error {
	values := make([]string, 0, len(cols))
	for _, c := range cols {
		values = append(values, c.Target)
	}
	return s.WriteRow(values)
}

// WriteRow 写一行数据。
func (s *XLSXSink) WriteRow(values []string) error {
	if s.sheet == nil {
		return fmt.Errorf("写入 Excel 失败：工作表未创建")
	}
	s.rowNum++
	var b strings.Builder
	fmt.Fprintf(&b, `<row r="%d">`, s.rowNum)
	for i, v := range values {
		fmt.Fprintf(&b, `<c r="%s%d" t="inlineStr"><is><t xml:space="preserve">`, xlsxColumnName(i), s.rowNum)
		if err := xml.EscapeText(&b, []byte(v)); err != nil {
			return fmt.Errorf("写入 Excel 失败：%w", err)
		}
		b.WriteString(`</t></is></c>`)
	}
	b.WriteString(`</row>`)
	if _, err := io.WriteString(s.sheet, b.String()); err != nil {
		return fmt.Errorf("写入 Excel 失败：%w", err)
	}
	return nil
}

// Close 收尾（补上 sheetData 结束标签并关闭压缩包）。
func (s *XLSXSink) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	if s.sheet != nil {
		if _, err := io.WriteString(s.sheet, xlsxSheetFooter); err != nil {
			return fmt.Errorf("写入 Excel 失败：%w", err)
		}
	}
	if err := s.zw.Close(); err != nil {
		return fmt.Errorf("写入 Excel 失败：%w", err)
	}
	return nil
}

// xlsxColumnName 把列序号转成 Excel 列名（0 → A，25 → Z，26 → AA）。
func xlsxColumnName(index int) string {
	name := ""
	for i := index; i >= 0; i = i/26 - 1 {
		name = string(rune('A'+i%26)) + name
	}
	return name
}

// OOXML 固定部件。
const (
	xlsxSheetHeader = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>`

	xlsxSheetFooter = `</sheetData></worksheet>`

	xlsxContentTypes = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
		`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
		`<Default Extension="xml" ContentType="application/xml"/>` +
		`<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>` +
		`<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>` +
		`</Types>`

	xlsxRootRels = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
		`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>` +
		`</Relationships>`

	xlsxWorkbook = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" ` +
		`xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">` +
		`<sheets><sheet name="vulnerabilities" sheetId="1" r:id="rId1"/></sheets>` +
		`</workbook>`

	xlsxWorkbookRels = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
		`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>` +
		`</Relationships>`
)
