package export

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/diting/diting/internal/store"
	"github.com/diting/diting/internal/testsupport"
)

// newTemplateStore 建立带迁移的模板存储。
func newTemplateStore(t *testing.T) *Store {
	t.Helper()
	pool := testsupport.NewTestDB(t)
	if err := store.Migrate(t.Context(), pool); err != nil {
		t.Fatalf("执行迁移失败：%v", err)
	}
	return NewStore(pool)
}

// TestTemplateCreateAndGet 新建模板后可按 ID 读回。
func TestTemplateCreateAndGet(t *testing.T) {
	store := newTemplateStore(t)

	tpl, err := store.Create(t.Context(), "标准清单", FormatCSV,
		json.RawMessage(`{"漏洞编号":"public_id","等级":"severity"}`), nil)
	if err != nil {
		t.Fatalf("新建模板失败：%v", err)
	}
	if tpl.Name != "标准清单" || tpl.Format != FormatCSV {
		t.Fatalf("模板内容不对：%+v", tpl)
	}

	got, err := store.Get(t.Context(), tpl.ID)
	if err != nil {
		t.Fatalf("读取模板失败：%v", err)
	}
	cols, err := got.Columns()
	if err != nil {
		t.Fatalf("解析模板列失败：%v", err)
	}
	if len(cols) != 2 {
		t.Fatalf("期望 2 列，实际 %d", len(cols))
	}
}

// TestTemplateCreateRejectsDuplicateName 同名模板要报明确的错。
func TestTemplateCreateRejectsDuplicateName(t *testing.T) {
	store := newTemplateStore(t)

	mapping := json.RawMessage(`{"漏洞编号":"public_id"}`)
	if _, err := store.Create(t.Context(), "同名", FormatCSV, mapping, nil); err != nil {
		t.Fatalf("第一次新建失败：%v", err)
	}
	_, err := store.Create(t.Context(), "同名", FormatCSV, mapping, nil)
	if !errors.Is(err, ErrTemplateNameTaken) {
		t.Fatalf("期望 ErrTemplateNameTaken，实际 %v", err)
	}
}

// TestTemplateCreateRejectsInvalid 非法模板要报错。
func TestTemplateCreateRejectsInvalid(t *testing.T) {
	store := newTemplateStore(t)

	cases := []struct {
		name    string
		tplName string
		format  string
		mapping json.RawMessage
	}{
		{name: "空名称", tplName: "  ", format: FormatCSV, mapping: json.RawMessage(`{"a":"title"}`)},
		{name: "未知格式", tplName: "x", format: "pdf", mapping: json.RawMessage(`{"a":"title"}`)},
		{name: "未知字段", tplName: "x", format: FormatCSV, mapping: json.RawMessage(`{"a":"nope"}`)},
		{name: "空映射", tplName: "x", format: FormatCSV, mapping: json.RawMessage(`{}`)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := store.Create(t.Context(), c.tplName, c.format, c.mapping, nil); err == nil {
				t.Fatalf("期望报错，实际 nil")
			}
		})
	}
}

// TestTemplateListAndDelete 列出与删除。
func TestTemplateListAndDelete(t *testing.T) {
	store := newTemplateStore(t)

	mapping := json.RawMessage(`{"漏洞编号":"public_id"}`)
	first, err := store.Create(t.Context(), "A", FormatCSV, mapping, nil)
	if err != nil {
		t.Fatalf("新建模板失败：%v", err)
	}
	if _, err := store.Create(t.Context(), "B", FormatXLSX, mapping, nil); err != nil {
		t.Fatalf("新建模板失败：%v", err)
	}

	list, err := store.List(t.Context())
	if err != nil {
		t.Fatalf("列出模板失败：%v", err)
	}
	if len(list) != 2 {
		t.Fatalf("期望 2 个模板，实际 %d", len(list))
	}
	if list[0].Name != "A" || list[1].Name != "B" {
		t.Fatalf("模板应按名称排序：%+v", list)
	}

	if err := store.Delete(t.Context(), first.ID); err != nil {
		t.Fatalf("删除模板失败：%v", err)
	}
	if err := store.Delete(t.Context(), first.ID); !errors.Is(err, ErrTemplateNotFound) {
		t.Fatalf("重复删除期望 ErrTemplateNotFound，实际 %v", err)
	}
}
