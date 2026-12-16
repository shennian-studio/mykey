package mykey

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"mykey/internal/crypto"
	"mykey/internal/store"
)

// 账号文档模型：站点 → 账号 → 条目。
// 一份账号 = 一份加密 JSON 文档，整体放进 accounts.doc（AES-GCM 密文）。
// document 内的字段（email/username/url/notes 等）可任意增删，不再加表列；
// SQLite 只保留 site/account_label 做明文索引（便于列表/树渲染），登录标识只在密文 JSON 内。
type AccountDoc struct {
	Site     string         `json:"site"`
	Label    string         `json:"label,omitempty"` // 账号标签（可空）：只是分组标签，不强制是邮箱/用户名
	Email    string         `json:"email,omitempty"`
	Username string         `json:"username,omitempty"`
	URL      string         `json:"url,omitempty"`
	Notes    string         `json:"notes,omitempty"`
	Items    []DocItem      `json:"items"`
	Extra    map[string]any `json:"extra,omitempty"` // 以后扩展字段都丢这里，不加列
}

type DocItem struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Value  string `json:"value"`
	Note   string `json:"note,omitempty"`
	Pinned bool   `json:"pinned,omitempty"`
}

func (d *AccountDoc) FindItem(name string) *DocItem {
	for i := range d.Items {
		if d.Items[i].Name == name {
			return &d.Items[i]
		}
	}
	return nil
}

func (d *AccountDoc) UpsertItem(it DocItem) {
	if ex := d.FindItem(it.Name); ex != nil {
		*ex = it
		return
	}
	d.Items = append(d.Items, it)
}

func (d *AccountDoc) RemoveItem(name string) bool {
	for i := range d.Items {
		if d.Items[i].Name == name {
			d.Items = append(d.Items[:i], d.Items[i+1:]...)
			return true
		}
	}
	return false
}

func accountAAD(site, label string, version int) []byte {
	return []byte(fmt.Sprintf("mykey:acct:%s:%s:v%d", site, label, version))
}

// encryptAccountDoc 把文档 JSON 用新 DEK 加密，并用两把 KEK 包装 DEK。
func (s *Service) encryptAccountDoc(doc *AccountDoc, version int) (ct, wYou, wSvc []byte, err error) {
	plain, err := json.Marshal(doc)
	if err != nil {
		return nil, nil, nil, err
	}
	dek, err := crypto.NewDEK()
	if err != nil {
		return nil, nil, nil, err
	}
	aad := accountAAD(doc.Site, doc.Label, version)
	ct, err = crypto.EncryptValue(dek, plain, aad)
	if err != nil {
		return nil, nil, nil, err
	}
	wYou, err = crypto.WrapDEK(s.kekYou, dek, aad)
	if err != nil {
		return nil, nil, nil, err
	}
	wSvc, err = crypto.WrapDEK(s.RootKey, dek, aad)
	if err != nil {
		return nil, nil, nil, err
	}
	return ct, wYou, wSvc, nil
}

func (s *Service) decryptAccountDoc(acct *store.Account, docBytes, wrapped []byte, version int, useYou bool) (*AccountDoc, error) {
	aad := accountAAD(acct.Site, acct.AccountLabel, version)
	kek := s.RootKey
	if useYou {
		if !s.Unlocked() {
			return nil, errors.New("未解锁")
		}
		kek = s.kekYou
	}
	dek, err := crypto.UnwrapDEK(kek, wrapped, aad)
	if err != nil {
		return nil, fmt.Errorf("解开账号 DEK 失败: %w", err)
	}
	pt, err := crypto.DecryptValue(dek, docBytes, aad)
	if err != nil {
		return nil, fmt.Errorf("解密账号文档失败: %w", err)
	}
	var doc AccountDoc
	if err := json.Unmarshal(pt, &doc); err != nil {
		return nil, fmt.Errorf("账号文档损坏: %w", err)
	}
	return &doc, nil
}

// loadAccountDoc 取账号行并解密当前版（useYou=true 走主密码）。
func (s *Service) loadAccountDoc(acct *store.Account, useYou bool) (*AccountDoc, error) {
	wrapped := acct.WrappedSvc
	if useYou {
		wrapped = acct.WrappedYou
	}
	return s.decryptAccountDoc(acct, acct.Doc, wrapped, acctVersion(acct), useYou)
}

func acctVersion(a *store.Account) int {
	if a == nil || a.Version <= 0 {
		return 1
	}
	return a.Version
}

// saveAccountDoc 加密并落库（新建或更新 + 归档版本）。
func (s *Service) saveAccountDoc(actor string, acct *store.Account, doc *AccountDoc) error {
	return s.saveAccountDocAction(actor, acct, doc, "set", "")
}

func (s *Service) saveAccountDocAction(actor string, acct *store.Account, doc *AccountDoc, action, target string) error {
	now := crypto.NowUnix()
	isNew := acct == nil
	var newVersion int
	var createdAt int64
	if isNew {
		newVersion = 1
		createdAt = now
		acct = &store.Account{Site: doc.Site, AccountLabel: doc.Label, CreatedAt: createdAt}
	} else {
		newVersion = acctVersion(acct) + 1
		createdAt = acct.CreatedAt
	}
	doc.Site = acct.Site
	doc.Label = acct.AccountLabel
	sort.Slice(doc.Items, func(i, j int) bool { return doc.Items[i].Name < doc.Items[j].Name })
	ct, wYou, wSvc, err := s.encryptAccountDoc(doc, newVersion)
	if err != nil {
		return err
	}
	row := &store.Account{
		ID: acct.ID, Site: acct.Site, AccountLabel: acct.AccountLabel,
		Doc: ct, WrappedYou: wYou, WrappedSvc: wSvc,
		Version: newVersion, Pinned: acct.Pinned, CreatedAt: createdAt, UpdatedAt: now,
	}
	if isNew {
		id, err := s.DB.CreateAccount(row)
		if err != nil {
			return err
		}
		row.ID = id
	} else {
		if err := s.DB.UpdateAccount(row); err != nil {
			return err
		}
	}
	if err := s.DB.ArchiveAccountVersion(&store.AccountVersion{
		AccountID: row.ID, Version: newVersion,
		Doc: ct, WrappedYou: wYou, WrappedSvc: wSvc,
		Action: action, CreatedAt: now,
	}); err != nil {
		return err
	}
	if !isNew && acct.Doc != nil {
		if err := s.DB.ArchiveAccountVersion(&store.AccountVersion{
			AccountID: row.ID, Version: acctVersion(acct),
			Doc: acct.Doc, WrappedYou: acct.WrappedYou, WrappedSvc: acct.WrappedSvc,
			Action: "set", CreatedAt: acct.UpdatedAt,
		}); err != nil {
			return err
		}
	}
	if target == "" {
		target = row.Site
		if row.AccountLabel != "" {
			target += ":" + row.AccountLabel
		}
	}
	var oldDoc *AccountDoc
	if !isNew && acct.Doc != nil && len(acct.Doc) > 0 {
		if od, err := s.decryptAccountDoc(acct, acct.Doc, acct.WrappedSvc, acctVersion(acct), false); err == nil {
			oldDoc = od
		}
	}
	detail := auditDocDetail(oldDoc, doc)
	return s.DB.AuditWith(actor, action, target, detail, now)
}

// auditDocDetail 生成变更摘要：只记条目名/字段标记，绝不落密钥值。
func auditDocDetail(old, neu *AccountDoc) string {
	if old == nil {
		return fmt.Sprintf("新建 %d 条条目", len(neu.Items))
	}
	var parts []string
	oldName := map[string]*DocItem{}
	for i := range old.Items {
		oldName[old.Items[i].Name] = &old.Items[i]
	}
	newName := map[string]*DocItem{}
	for i := range neu.Items {
		newName[neu.Items[i].Name] = &neu.Items[i]
	}
	var added, removed, updated []string
	for n, it := range newName {
		if oldName[n] == nil {
			added = append(added, n)
		} else if oldName[n].Value != it.Value {
			updated = append(updated, n)
		} else if oldName[n].Note != it.Note {
			updated = append(updated, n)
		} else if oldName[n].Kind != it.Kind {
			updated = append(updated, n)
		} else if oldName[n].Pinned != it.Pinned {
			updated = append(updated, n)
		}
	}
	for n := range oldName {
		if newName[n] == nil {
			removed = append(removed, n)
		}
	}
	if len(added) > 0 {
		parts = append(parts, "新增 "+strings.Join(added, "、"))
	}
	if len(removed) > 0 {
		parts = append(parts, "删除 "+strings.Join(removed, "、"))
	}
	if len(updated) > 0 {
		parts = append(parts, "更新 "+strings.Join(updated, "、"))
	}
	if old.Label != neu.Label {
		parts = append(parts, "账号改名 "+old.Label+"→"+neu.Label)
	}
	if old.Email != neu.Email {
		parts = append(parts, "邮箱已改")
	}
	if old.Username != neu.Username {
		parts = append(parts, "用户名已改")
	}
	if old.URL != neu.URL {
		parts = append(parts, "网址已改")
	}
	if old.Notes != neu.Notes {
		parts = append(parts, "备注已改")
	}
	if len(parts) == 0 {
		parts = append(parts, fmt.Sprintf("条目数 %d→%d", len(old.Items), len(neu.Items)))
	}
	return strings.Join(parts, "；")
}

// ---- 账号文档对外操作（写入走这里；读取在 account_read.go） ----

// UpsertAccountItem 结构化写入一条：站点 → 账号 → 条目。
// accountLabel/account 可空；email/username 只作为文档普通字段存，不自动推导、不补值。
func (s *Service) UpsertAccountItem(actor, site, accountLabel, account, itemName, kind, note, value string) error {
	if !s.Unlocked() {
		return errors.New("未解锁")
	}
	site = strings.TrimSpace(site)
	if site == "" {
		return errors.New("站点不能为空：请用单个单词，如 example.com")
	}
	if strings.Contains(site, "/") {
		return errors.New("站点不能包含斜杠 /")
	}
	accountLabel = strings.TrimSpace(accountLabel)
	if strings.Contains(accountLabel, "/") {
		return errors.New("账号标签不能包含斜杠 /")
	}
	itemName = strings.TrimSpace(itemName)
	if itemName == "" {
		return errors.New("条目名不能为空")
	}
	if strings.Contains(itemName, "/") {
		return errors.New("条目名不能包含斜杠 /")
	}
	kind = NormalizeKind(kind)

	acct, err := s.DB.GetAccountBySiteLabel(site, accountLabel)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	var doc *AccountDoc
	if acct == nil {
		doc = &AccountDoc{Site: site, Label: accountLabel, Items: []DocItem{}}
	} else {
		doc, err = s.loadAccountDoc(acct, true)
		if err != nil {
			return err
		}
	}
	// account 是兼容输入：含 @ 放 Email，否则放 Username；只更新明确提供的字段。
	account = strings.TrimSpace(account)
	if account != "" {
		if strings.Contains(account, "@") {
			doc.Email = account
		} else {
			doc.Username = account
		}
	}
	doc.UpsertItem(DocItem{Name: itemName, Kind: kind, Value: value, Note: note})
	return s.saveAccountDoc(actor, acct, doc)
}

// RenameDocItem 重命名条目：站点/账号标签/条目 → 新名，值、类型、备注不动。
func (s *Service) RenameDocItem(actor, fullName, newName string) error {
	if !s.Unlocked() {
		return errors.New("未解锁")
	}
	newName = strings.TrimSpace(newName)
	if newName == "" {
		return errors.New("条目名不能为空")
	}
	if strings.Contains(newName, "/") {
		return errors.New("条目名不能包含斜杠 /")
	}
	doc, item, acct, err := s.findItem(fullName, true)
	if err != nil {
		return err
	}
	if item.Name == newName {
		return nil
	}
	for i := range doc.Items {
		if doc.Items[i].Name == newName {
			return fmt.Errorf("同名条目已存在：%s", newName)
		}
	}
	item.Name = newName
	return s.saveAccountDocAction(actor, acct, doc, "rename", fullName)
}

// MoveDocItem 把条目从当前账号移到目标站点/账号分组：先建目标，再删源（值/类型/备注不动）。
func (s *Service) MoveDocItem(actor, fullName, newSite, newLabel string) error {
	if !s.Unlocked() {
		return errors.New("未解锁")
	}
	_, item, acct, err := s.findItem(fullName, true)
	if err != nil {
		return err
	}
	newSite = strings.TrimSpace(newSite)
	newLabel = strings.TrimSpace(newLabel)
	if newSite == "" {
		return errors.New("目标站点不能为空")
	}
	if strings.Contains(newSite, "/") || strings.Contains(newLabel, "/") {
		return errors.New("目标站点/账号不能包含斜杠 /")
	}
	if acct.Site == newSite && acct.AccountLabel == newLabel {
		return nil // 未移动
	}
	// 目标账号同名冲突检测（不静默覆盖）
	if tgt, err := s.DB.GetAccountBySiteLabel(newSite, newLabel); err == nil && tgt != nil {
		nd, derr := s.loadAccountDoc(tgt, true)
		if derr != nil {
			return derr
		}
		if nd.FindItem(item.Name) != nil {
			return fmt.Errorf("目标账号已有同名条目：%s", item.Name)
		}
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	// 先建目标账号条目，再删源（避免中途失败丢数据）
	if err := s.UpsertAccountItem(actor, newSite, newLabel, "", item.Name, item.Kind, item.Note, item.Value); err != nil {
		return err
	}
	if err := s.DeleteDocItem(actor, fullName); err != nil {
		return err
	}
	return s.DB.Audit(actor, "move", fmt.Sprintf("%s → %s/%s", fullName, newSite, newLabel), crypto.NowUnix())
}

// RenameSite 重命名整个站点（分组）：该站点下所有账号文档的 Site 一并改，
// 值/类型/备注不动。newSite 已存在则拒绝（不静默合并）。审计记 rename-site。
func (s *Service) RenameSite(actor, oldSite, newSite string) error {
	if !s.Unlocked() {
		return errors.New("未解锁")
	}
	oldSite = strings.TrimSpace(oldSite)
	newSite = strings.TrimSpace(newSite)
	if newSite == "" {
		return errors.New("新站点名不能为空")
	}
	if strings.ContainsAny(newSite, "/ \t") {
		return errors.New("站点名需为单个单词，不能含空格或斜杠")
	}
	if oldSite == newSite {
		return nil
	}
	accts, err := s.DB.ListAccounts()
	if err != nil {
		return err
	}
	var mine []*store.Account
	var hasTarget bool
	for i := range accts {
		if accts[i].Site == oldSite {
			mine = append(mine, &accts[i])
		}
		if accts[i].Site == newSite {
			hasTarget = true
		}
	}
	if len(mine) == 0 {
		return fmt.Errorf("站点不存在：%s", oldSite)
	}
	if hasTarget {
		return fmt.Errorf("目标站点已存在：%s（不合并，先删除或改别的名字）", newSite)
	}
	for _, acct := range mine {
		doc, err := s.loadAccountDoc(acct, true)
		if err != nil {
			return err
		}
		doc.Site = newSite
		acct.Site = newSite
		if err := s.saveAccountDocAction(actor, acct, doc, "rename-site", oldSite+"/"+newSite); err != nil {
			return err
		}
	}
	return nil
}

// SetManualOrder 保存条目手动排序（全局 full 名顺序，meta manual_order），审计 reorder。
// 传空数组 = 清除手动排序，回到默认排序。
func (s *Service) SetManualOrder(actor string, names []string) error {
	if !s.Unlocked() {
		return errors.New("未解锁")
	}
	if len(names) == 0 {
		return s.DB.DeleteMeta("manual_order")
	}
	b, _ := json.Marshal(names)
	if err := s.DB.SetMeta("manual_order", b); err != nil {
		return err
	}
	return s.DB.Audit(actor, "reorder", fmt.Sprintf("%d 条", len(names)), crypto.NowUnix())
}

// SetSiteOrder 保存站点（分组）手动排序（meta site_order），审计 reorder-sites。
// 传空数组 = 清除，回到字母序。
func (s *Service) SetSiteOrder(actor string, sites []string) error {
	if !s.Unlocked() {
		return errors.New("未解锁")
	}
	if len(sites) == 0 {
		return s.DB.DeleteMeta("site_order")
	}
	b, _ := json.Marshal(sites)
	if err := s.DB.SetMeta("site_order", b); err != nil {
		return err
	}
	return s.DB.Audit(actor, "reorder-sites", strings.Join(sites, ", "), crypto.NowUnix())
}

// SiteOrder 读站点手动排序；无则返回 nil（前端回退字母序）。
func (s *Service) SiteOrder() []string {
	b, ok, _ := s.DB.GetMeta("site_order")
	if !ok {
		return nil
	}
	var out []string
	if err := json.Unmarshal(b, &out); err != nil {
		return nil
	}
	return out
}
// note 为空串即清空备注。
func (s *Service) SetDocItemNote(actor, fullName, note string) error {
	if !s.Unlocked() {
		return errors.New("未解锁")
	}
	doc, item, acct, err := s.findItem(fullName, true)
	if err != nil {
		return err
	}
	if item.Note == note {
		return nil
	}
	item.Note = note
	return s.saveAccountDocAction(actor, acct, doc, "note", fullName)
}

// GetAccountItemValue 取一条值（useYou=true 主密码路径；false 服务路径）。
// fullName 为“站点/条目”（账号标签为空）或“站点/账号标签/条目”。
func (s *Service) GetAccountItemValue(fullName string, useYou bool) (string, error) {
	doc, item, acct, err := s.findItem(fullName, useYou)
	if err != nil {
		return "", err
	}
	_ = doc
	_ = acct
	return item.Value, nil
}

// findAccountAndItemName 只定位账号与目标条目名，不要求条目当前仍存在。
func (s *Service) findAccountAndItemName(fullName string) (*store.Account, string, error) {
	fullName = strings.TrimSpace(fullName)
	parts := strings.Split(fullName, "/")
	if len(parts) < 2 || len(parts) > 3 {
		return nil, "", fmt.Errorf("名称格式应为 站点/条目 或 站点/账号标签/条目")
	}
	site := strings.TrimSpace(parts[0])
	itemName := strings.TrimSpace(parts[len(parts)-1])
	label := ""
	if len(parts) == 3 {
		label = strings.TrimSpace(parts[1])
	}
	acct, err := s.DB.GetAccountBySiteLabel(site, label)
	if err != nil {
		return nil, "", err
	}
	return acct, itemName, nil
}

// findItem 按“站点/账号标签/条目”定位条目并返回所属文档。
// 账号标签为空时，全名是“站点/条目”；标签非空时是“站点/标签/条目”。
// 不再接受裸条目名，避免跨站点同名条目误命中。
func (s *Service) findItem(fullName string, useYou bool) (*AccountDoc, *DocItem, *store.Account, error) {
	fullName = strings.TrimSpace(fullName)
	parts := strings.Split(fullName, "/")
	if len(parts) < 2 || len(parts) > 3 {
		return nil, nil, nil, fmt.Errorf("名称格式应为 站点/条目 或 站点/账号标签/条目")
	}
	site := strings.TrimSpace(parts[0])
	itemName := strings.TrimSpace(parts[len(parts)-1])
	label := ""
	if len(parts) == 3 {
		label = strings.TrimSpace(parts[1])
	}
	if site == "" || itemName == "" {
		return nil, nil, nil, fmt.Errorf("名称格式应为 站点/条目 或 站点/账号标签/条目")
	}
	acct, err := s.DB.GetAccountBySiteLabel(site, label)
	if err != nil {
		return nil, nil, nil, err
	}
	doc, err := s.loadAccountDoc(acct, useYou)
	if err != nil {
		return nil, nil, nil, err
	}
	it := doc.FindItem(itemName)
	if it == nil {
		return nil, nil, nil, store.ErrNotFound
	}
	return doc, it, acct, nil
}
