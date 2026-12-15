package mykey

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"mykey/internal/crypto"
	"mykey/internal/store"
)

// 列表/搜索：基于账号文档解密当前页后展开条目（个人库规模足够）。
// 分页在解密展开后做：先按索引排序取候选账号，再解密展开、过滤、分页。

type FlatItem struct {
	Site         string
	AccountLabel string
	Email        string
	Username     string
	Name         string
	Kind         string
	Note         string
	Version      int
	Pinned       bool
	CreatedAt    int64
	UpdatedAt    int64
	AccountID    int64
}

// AccountDisplay 返回便于兼容旧调用方的登录标识：有邮箱优先，否则用用户名。
func (f FlatItem) AccountDisplay() string {
	if f.Email != "" {
		return f.Email
	}
	return f.Username
}

func (f FlatItem) FullName() string {
	if f.AccountLabel != "" {
		return f.Site + "/" + f.AccountLabel + "/" + f.Name
	}
	if f.Site != "" {
		return f.Site + "/" + f.Name
	}
	return f.Name
}

func sortFlat(items []FlatItem, sortBy string, manual []string, siteOrder []string) {
	// 站点排名：手动排序优先，未列出的站点按字母序接在后面
	rank := map[string]int{}
	if len(siteOrder) > 0 {
		for i, s := range siteOrder {
			rank[s] = i
		}
		missing := map[string]bool{}
		for _, it := range items {
			if _, ok := rank[it.Site]; !ok {
				missing[it.Site] = true
			}
		}
		keys := make([]string, 0, len(missing))
		for k := range missing {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for i, k := range keys {
			rank[k] = len(siteOrder) + i
		}
	}
	switch sortBy {
	case "manual":
		pos := map[string]int{}
		for i, n := range manual {
			pos[n] = i
		}
		sort.SliceStable(items, func(i, j int) bool {
			pi, oki := pos[items[i].FullName()]
			pj, okj := pos[items[j].FullName()]
			if oki && okj {
				return pi < pj
			}
			if oki {
				return true
			}
			if okj {
				return false
			}
			return items[i].FullName() < items[j].FullName()
		})
	case "updated":
		sort.SliceStable(items, func(i, j int) bool {
			if items[i].Pinned != items[j].Pinned {
				return items[i].Pinned
			}
			if items[i].UpdatedAt != items[j].UpdatedAt {
				return items[i].UpdatedAt > items[j].UpdatedAt
			}
			return items[i].FullName() < items[j].FullName()
		})
	case "created":
		sort.SliceStable(items, func(i, j int) bool {
			if items[i].Pinned != items[j].Pinned {
				return items[i].Pinned
			}
			if items[i].CreatedAt != items[j].CreatedAt {
				return items[i].CreatedAt > items[j].CreatedAt
			}
			return items[i].FullName() < items[j].FullName()
		})
	case "name":
		sort.SliceStable(items, func(i, j int) bool {
			if items[i].Pinned != items[j].Pinned {
				return items[i].Pinned
			}
			if items[i].Name != items[j].Name {
				return items[i].Name < items[j].Name
			}
			return items[i].FullName() < items[j].FullName()
		})
	default:
		sort.SliceStable(items, func(i, j int) bool {
			if items[i].Pinned != items[j].Pinned {
				return items[i].Pinned
			}
			if rank[items[i].Site] != rank[items[j].Site] {
				return rank[items[i].Site] < rank[items[j].Site]
			}
			if items[i].Site != items[j].Site {
				return items[i].Site < items[j].Site
			}
			if items[i].AccountLabel != items[j].AccountLabel {
				return items[i].AccountLabel < items[j].AccountLabel
			}
			return items[i].Name < items[j].Name
		})
	}
}

// ListFlatItems 解密全部账号并展开条目，q 按站点/账号标签/邮箱/用户名/条目名/备注模糊匹配。
// group 非空时只看该站点（精确或前缀）。
func (s *Service) ListFlatItems(q, sortBy, group string, pinnedOnly bool, useYou bool) ([]FlatItem, error) {
	idx, err := s.DB.ListAccountIndex()
	if err != nil {
		return nil, err
	}
	q = strings.ToLower(strings.TrimSpace(q))
	var out []FlatItem
	for i := range idx {
		a := idx[i]
		if group != "" && a.Site != group && !strings.HasPrefix(a.Site, group+"/") {
			continue
		}
		full, err := s.DB.GetAccountByID(a.ID)
		if err != nil {
			continue
		}
		doc, err := s.loadAccountDoc(full, useYou)
		if err != nil {
			return nil, err
		}
		for _, it := range doc.Items {
			fi := FlatItem{
				Site: doc.Site, AccountLabel: doc.Label, Email: doc.Email, Username: doc.Username,
				Name: it.Name, Kind: it.Kind, Note: it.Note,
				Version: acctVersion(full), Pinned: it.Pinned,
				CreatedAt: full.CreatedAt, UpdatedAt: full.UpdatedAt, AccountID: full.ID,
			}
			if pinnedOnly && !fi.Pinned {
				continue
			}
			if q != "" {
				hay := strings.ToLower(fi.Site + " " + fi.AccountLabel + " " + fi.Email + " " + fi.Username + " " + fi.Name + " " + fi.Note + " " + fi.FullName())
				if !strings.Contains(hay, q) {
					continue
				}
			}
			out = append(out, fi)
		}
	}
	sortFlat(out, sortBy, manualOrder(s, sortBy), s.SiteOrder())
	return out, nil
}

// manualOrder 取 meta 里持久化的手动顺序（仅 sortBy=manual 时读），full 名列表。
func manualOrder(s *Service, sortBy string) []string {
	if sortBy != "manual" {
		return nil
	}
	b, ok, _ := s.DB.GetMeta("manual_order")
	if !ok {
		return nil
	}
	var out []string
	if err := json.Unmarshal(b, &out); err != nil {
		return nil
	}
	return out
}

// ListPageDocs 分页后的条目列表 + 站点计数（边栏树只跟随 q，不跟随站点筛选）。
func (s *Service) ListPageDocs(q, sortBy, group, account string, pinnedOnly bool, limit, offset int, useYou bool) ([]FlatItem, int, map[string]map[string]int, error) {
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 {
		limit = 50
	}
	all, err := s.ListFlatItems(q, sortBy, group, pinnedOnly, useYou)
	if err != nil {
		return nil, 0, nil, err
	}
	if account != "" {
		filtered := make([]FlatItem, 0, len(all))
		for _, it := range all {
			if it.AccountLabel == account {
				filtered = append(filtered, it)
			}
		}
		all = filtered
	}
	total := len(all)
	// 站点→账号计数：同一 q 下全量（不带 group/account/pinned 过滤）；
	// 账号标签为空时落在 "" 键上，前端据此决定站点是不是父节点。
	counts := map[string]map[string]int{}
	{
		full, err := s.ListFlatItems(q, sortBy, "", false, useYou)
		if err != nil {
			return nil, 0, nil, err
		}
		for _, it := range full {
			m := counts[it.Site]
			if m == nil {
				m = map[string]int{}
				counts[it.Site] = m
			}
			m[it.AccountLabel]++
		}
	}
	if offset > total {
		return []FlatItem{}, total, counts, nil
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return all[offset:end], total, counts, nil
}

// ---- 条目级读写（兼容旧 full_name 与三层全名） ----

func (s *Service) GetDocItemValue(fullName string, useYou bool) (string, *AccountDoc, *store.Account, error) {
	doc, item, acct, err := s.findItem(fullName, useYou)
	if err != nil {
		return "", nil, nil, err
	}
	return item.Value, doc, acct, nil
}

func (s *Service) DeleteDocItem(actor, fullName string) error {
	if !s.Unlocked() {
		return errors.New("未解锁")
	}
	doc, item, acct, err := s.findItem(fullName, true)
	if err != nil {
		return err
	}
	if !doc.RemoveItem(item.Name) {
		return store.ErrNotFound
	}
	// 删除也保存为新账号版本；账号行保留为墓碑，历史和回滚仍可寻址。
	return s.saveAccountDocAction(actor, acct, doc, "delete", fullName)
}

func (s *Service) SetDocPinned(fullName string, pinned bool) error {
	doc, item, acct, err := s.findItem(fullName, true)
	if err != nil {
		return err
	}
	item.Pinned = pinned
	return s.saveAccountDoc("you(pin)", acct, doc)
}

// ---- 历史与回滚（账号版本） ----

func (s *Service) AccountHistoryByItem(fullName string) ([]store.AccountVersion, *store.Account, string, error) {
	_, item, acct, err := s.findItem(fullName, true)
	if err != nil {
		// 条目可能已删除（账号文档保留为空墓碑）；仍按账号定位并返回历史。
		located, itemName, lerr := s.findAccountAndItemName(fullName)
		if lerr != nil {
			return nil, nil, "", err
		}
		acct = located
		item = &DocItem{Name: itemName}
	}
	vers, err := s.DB.ListAccountVersions(acct.ID)
	if err != nil {
		return nil, nil, "", err
	}
	out := make([]store.AccountVersion, 0, len(vers))
	for i := range vers {
		v := &vers[i]
		doc, derr := s.decryptAccountDoc(acct, v.Doc, pickedWrapped(v, true), v.Version, true)
		if derr != nil {
			continue
		}
		if doc.FindItem(item.Name) != nil {
			out = append(out, *v)
		}
	}
	return out, acct, item.Name, nil
}

func (s *Service) GetAccountVersionDoc(acct *store.Account, version int, useYou bool) (*AccountDoc, error) {
	if version == acctVersion(acct) {
		return s.loadAccountDoc(acct, useYou)
	}
	hv, err := s.DB.GetAccountVersion(acct.ID, version)
	if err != nil {
		return nil, fmt.Errorf("版本 v%d 不存在", version)
	}
	return s.decryptAccountDoc(acct, hv.Doc, pickedWrapped(hv, useYou), version, useYou)
}

func pickedWrapped(v *store.AccountVersion, useYou bool) []byte {
	if useYou {
		return v.WrappedYou
	}
	return v.WrappedSvc
}

// RollbackDocItem 把条目回滚到指定账号版本中的值（生成新账号版本；找不到该版本条目则报错）。
func (s *Service) RollbackDocItem(actor, fullName string, toVersion int) (int, error) {
	_, item, acct, err := s.findItem(fullName, true)
	if err != nil {
		located, itemName, lerr := s.findAccountAndItemName(fullName)
		if lerr != nil {
			return 0, err
		}
		acct = located
		item = &DocItem{Name: itemName}
	}
	if acct == nil || item == nil {
		return 0, store.ErrNotFound
	}
	oldDoc, err := s.GetAccountVersionDoc(acct, toVersion, true)
	if err != nil {
		return 0, err
	}
	oldItem := oldDoc.FindItem(item.Name)
	if oldItem == nil {
		return 0, fmt.Errorf("版本 v%d 中没有条目 %s", toVersion, item.Name)
	}
	curDoc, err := s.loadAccountDoc(acct, true)
	if err != nil {
		return 0, err
	}
	curDoc.UpsertItem(*oldItem)
	if err := s.saveAccountDocAction(actor, acct, curDoc, "rollback", fullName); err != nil {
		return 0, err
	}
	_ = s.DB.Audit(actor, "rollback", fmt.Sprintf("%s@v%d", fullName, toVersion), crypto.NowUnix())
	updated, err := s.DB.GetAccountByID(acct.ID)
	if err != nil {
		return 0, err
	}
	return acctVersion(updated), nil
}

var _ = time.Now
