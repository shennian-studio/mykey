package mykey

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"mykey/internal/store"
)

// MigrateSecretsToAccounts 把旧 secrets 行迁移为账号文档（站点→账号→条目）。
// 迁移幂等：相同旧行已迁入当前账号文档时不重复写入；旧表保留不动（只读兜底）。
// 必须在已解锁状态下调用（需要把旧行值解密再装进文档加密）。
func (s *Service) MigrateSecretsToAccounts(actor string) (int, error) {
	if !s.Unlocked() {
		return 0, errLocked()
	}
	existing, err := s.DB.ListAccounts()
	if err != nil {
		return 0, err
	}
	// 已迁移过则跳过。生产库可能已经存在迁移阶段生成的空账号文档，
	// 此时只要旧表仍有数据，就继续按旧表补齐/修复，而不是永久跳过。
	if len(existing) > 0 {
		oldCount, err := s.DB.CountSecrets()
		if err != nil {
			return 0, err
		}
		if oldCount == 0 {
			return 0, nil
		}
	}
	oldRows, err := s.DB.ListSecretsWithCiphertext()
	if err != nil {
		return 0, err
	}
	if len(oldRows) == 0 {
		return 0, nil
	}
	// 按 site|account_label 分组装文档
	type key struct{ site, label string }
	groups := map[key][]store.Secret{}
	order := []key{}
	for _, r := range oldRows {
		site := r.Site
		if site == "" {
			site = r.Group
			if i := strings.LastIndex(site, "/"); i >= 0 {
				site = site[i+1:]
			}
		}
		k := key{site: site, label: r.AccountLabel}
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], r)
	}
	sort.Slice(order, func(i, j int) bool {
		if order[i].site != order[j].site {
			return order[i].site < order[j].site
		}
		return order[i].label < order[j].label
	})
	migrated := 0
	for _, k := range order {
		// 已有账号文档时在现有文档上合并；不存在时新建。
		acct, err := s.DB.GetAccountBySiteLabel(k.site, k.label)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return migrated, err
		}
		var doc *AccountDoc
		if acct == nil {
			doc = &AccountDoc{Site: k.site, Label: k.label, Items: []DocItem{}}
		} else {
			doc, err = s.loadAccountDoc(acct, true)
			if err != nil {
				return migrated, fmt.Errorf("读取已有账号文档 %s/%s 失败: %w", k.site, k.label, err)
			}
		}
		changed := false
		for _, r := range groups[k] {
			if r.Account != "" {
				if strings.Contains(r.Account, "@") {
					doc.Email = r.Account
				} else {
					doc.Username = r.Account
				}
			}
			val, derr := s.decryptWith(&r, r.Cipher, r.WrappedYou, true)
			if derr != nil {
				return migrated, fmt.Errorf("迁移旧密钥 %s 失败: %w", r.FullName(), derr)
			}
			itemName := r.Name
			if strings.Contains(itemName, "/") {
				// 旧 CLI 可能把 SITE/NAME 一并存进 name；迁移时只取条目名末段。
				if i := strings.LastIndex(itemName, "/"); i >= 0 {
					itemName = itemName[i+1:]
				}
			}
			if itemName == "" {
				return migrated, fmt.Errorf("迁移旧密钥 %s 失败: 条目名为空", r.FullName())
			}
			// 只补齐“当前文档里缺失”的条目或值不同的条目。
			// 关键：条目已被用户在文档模型下删除时（墓碑文档中不存在），
			// 绝不因旧表仍有行而在每次解锁时复活——迁移只在文档从未包含该条目时补齐。
			// 用账号历史版本判断：任一历史版本包含该条目，说明它曾被管理过，尊重删除。
			existedBefore := false
			if acct != nil {
				for _, hv := range mustListAccountVersions(s, acct) {
					hd, derr := s.decryptAccountDoc(acct, hv.Doc, pickedWrapped(&hv, true), hv.Version, true)
					if derr == nil && hd.FindItem(itemName) != nil {
						existedBefore = true
						break
					}
				}
			}
			if ex := doc.FindItem(itemName); ex != nil && ex.Value == val && ex.Kind == NormalizeKind(r.Kind) && ex.Note == r.Note {
				continue
			}
			if existedBefore && doc.FindItem(itemName) == nil {
				continue // 已删除：不复活
			}
			doc.UpsertItem(DocItem{Name: itemName, Kind: NormalizeKind(r.Kind), Value: val, Note: r.Note})
			changed = true
			migrated++
		}
		// 收藏状态：组内任一条收藏则账号文档收藏（迁移兜底）
		pinned := acct != nil && acct.IsPinned()
		for _, r := range groups[k] {
			if r.IsPinned() {
				pinned = true
				break
			}
		}
		if changed || acct == nil {
			if err := s.saveAccountDoc(actor, acct, doc); err != nil {
				return migrated, err
			}
		}
		if pinned {
			saved, gerr := s.DB.GetAccountBySiteLabel(k.site, k.label)
			if gerr != nil {
				return migrated, gerr
			}
			saved.Pinned = 1
			if err := s.DB.UpdateAccount(saved); err != nil {
				return migrated, err
			}
		}
	}
	return migrated, nil
}

// mustListAccountVersions 读取账号历史版本；读失败返回空（迁移按未曾有过处理）。
func mustListAccountVersions(s *Service, acct *store.Account) []store.AccountVersion {
	vers, err := s.DB.ListAccountVersions(acct.ID)
	if err != nil {
		return nil
	}
	return vers
}

func errLocked() error { return errNotUnlocked }

var errNotUnlocked = &lockedError{}

type lockedError struct{}

func (*lockedError) Error() string { return "未解锁" }
