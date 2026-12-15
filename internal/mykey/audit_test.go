package mykey

import (
	"strings"
	"testing"
)

func TestAuditDocDetailNew(t *testing.T) {
	d := &AccountDoc{Items: []DocItem{{Name: "a"}, {Name: "b"}}}
	got := auditDocDetail(nil, d)
	if got != "新建 2 条条目" {
		t.Fatalf("want 新建 2 条条目, got %q", got)
	}
}

func TestAuditDocDetailDiff(t *testing.T) {
	old := &AccountDoc{Label: "old", Items: []DocItem{{Name: "a", Value: "v1"}, {Name: "b", Value: "v2"}, {Name: "c", Value: "v3"}}}
	neu := &AccountDoc{Label: "new", Items: []DocItem{{Name: "a", Value: "v1"}, {Name: "b", Value: "CHANGED"}, {Name: "d", Value: "v4"}}}
	got := auditDocDetail(old, neu)
	for _, want := range []string{"新增 d", "删除 c", "更新 b", "账号改名 old→new"} {
		if !strings.Contains(got, want) {
			t.Fatalf("want %q in %q", want, got)
		}
	}
	if strings.Contains(got, "CHANGED") {
		t.Fatalf("不得泄露密钥值: %q", got)
	}
}

func TestAuditDocDetailNoChange(t *testing.T) {
	old := &AccountDoc{Items: []DocItem{{Name: "a", Value: "v1"}}}
	neu := &AccountDoc{Items: []DocItem{{Name: "a", Value: "v1"}}}
	got := auditDocDetail(old, neu)
	if got != "条目数 1→1" {
		t.Fatalf("want 条目数 1→1, got %q", got)
	}
}
