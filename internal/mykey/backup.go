package mykey

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"mykey/internal/crypto"
	"mykey/internal/store"
)

// 备份设置存放在 meta 表中（加密库内）：总开关 + 周期 + 保留份数 + 上次自动备份时间。
const (
	metaBackupSettings   = "settings.backup"
	metaBackupLastAuto   = "backup.last_auto"
	metaBackupLastManual = "backup.last_manual"
)

// BackupSettings 备份设置（可在网页设置页开关/调整）。
type BackupSettings struct {
	Enabled       bool   `json:"enabled"`        // 自动备份总开关
	IntervalHours int    `json:"interval_hours"` // 自动备份间隔（小时）
	Keep          int    `json:"keep"`           // 保留份数（新→旧，超出自动删旧轮转）
	IncludeRoot   bool   `json:"include_root"`   // 备份包是否打入 root.key
	Dir           string `json:"dir"`            // 备份目录（空=库目录下 backups/；相对路径按当前工作目录解析）
	// 以下为只读回显字段（保存时忽略，仅 GET 时填充）
	ResolvedDir  string `json:"resolved_dir,omitempty"`   // 实际生效的绝对目录
	LastAutoAt   int64  `json:"last_auto_at,omitempty"`   // 上次自动备份时间（unix，0=从未）
	LastManualAt int64  `json:"last_manual_at,omitempty"` // 上次手动备份时间（unix，0=从未）
	NextAutoAt   int64  `json:"next_auto_at,omitempty"`   // 下次自动备份预计时间（unix，未开启时 0）
}

func DefaultBackupSettings() BackupSettings {
	return BackupSettings{Enabled: false, IntervalHours: 24, Keep: 10, IncludeRoot: true, Dir: ""}
}

func (s *Service) GetBackupSettings() (BackupSettings, error) {
	out := DefaultBackupSettings()
	raw, ok, err := s.DB.GetMeta(metaBackupSettings)
	if err != nil {
		return out, err
	}
	if !ok || len(raw) == 0 {
		// 从未保存过设置时也要回显默认生效目录，避免前端空白
		dir := out.Dir
		if dir == "" {
			dir = filepath.Join(filepath.Dir(s.DBPath), "backups")
		}
		if !filepath.IsAbs(dir) {
			if abs, err := filepath.Abs(dir); err == nil {
				dir = abs
			}
		}
		out.ResolvedDir = dir
		return out, nil
	}
	_ = json.Unmarshal(raw, &out)
	if out.IntervalHours <= 0 {
		out.IntervalHours = DefaultBackupSettings().IntervalHours
	}
	if out.Keep <= 0 {
		out.Keep = DefaultBackupSettings().Keep
	}
	out.Dir = strings.TrimSpace(out.Dir)
	// 只读回显：解析实际目录 + 上次备份时间（不落库）
	dir := out.Dir
	if dir == "" {
		dir = filepath.Join(filepath.Dir(s.DBPath), "backups")
	}
	if !filepath.IsAbs(dir) {
		if abs, err := filepath.Abs(dir); err == nil {
			dir = abs
		}
	}
	out.ResolvedDir = dir
	if raw, ok, err := s.DB.GetMeta(metaBackupLastAuto); err == nil && ok {
		fmt.Sscan(string(raw), &out.LastAutoAt)
	}
	if raw, ok, err := s.DB.GetMeta(metaBackupLastManual); err == nil && ok {
		fmt.Sscan(string(raw), &out.LastManualAt)
	}
	if out.Enabled {
		last := out.LastAutoAt
		if last == 0 {
			last = out.LastManualAt
		}
		if last == 0 {
			out.NextAutoAt = crypto.NowUnix()
		} else {
			out.NextAutoAt = last + int64(out.IntervalHours)*3600
		}
	}
	return out, nil
}

func (s *Service) SetBackupSettings(in BackupSettings) (BackupSettings, error) {
	out := DefaultBackupSettings()
	raw, ok, err := s.DB.GetMeta(metaBackupSettings)
	if err == nil && ok && len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	// 指针式更新：前端只传变更字段时用零值不覆盖（bool false 需区分：用整对象保存，只接受完整请求）
	out = in
	if out.IntervalHours <= 0 {
		out.IntervalHours = DefaultBackupSettings().IntervalHours
	}
	if out.IntervalHours > 24*365 {
		out.IntervalHours = 24 * 365
	}
	if out.Keep < 1 {
		out.Keep = 1
	}
	if out.Keep > 200 {
		out.Keep = 200
	}
	out.Dir = strings.TrimSpace(out.Dir)
	out.ResolvedDir = ""
	out.LastAutoAt = 0
	out.LastManualAt = 0
	out.NextAutoAt = 0
	if out.Dir != "" {
		if fi, serr := os.Stat(out.Dir); serr == nil && !fi.IsDir() {
			return out, fmt.Errorf("备份目录不是目录: %s", out.Dir)
		}
		if err := os.MkdirAll(out.Dir, 0o700); err != nil {
			return out, fmt.Errorf("备份目录不可创建: %s: %w", out.Dir, err)
		}
	}
	b, err := json.Marshal(out)
	if err != nil {
		return out, err
	}
	if err := s.DB.SetMeta(metaBackupSettings, b); err != nil {
		return out, err
	}
	return out, nil
}

// BackupInfo 一份备份的元信息（列表展示）。
type BackupInfo struct {
	Name      string `json:"name"`       // 文件名，如 mykey-2026....zip
	Path      string `json:"path"`       // 绝对路径
	Size      int64  `json:"size"`       // 字节
	CreatedAt int64  `json:"created_at"` // 文件修改时间（unix）
	SHA256    string `json:"sha256"`     // 内容哈希（小写 hex）
	Kind      string `json:"kind"`       // manual | auto
}

func (s *Service) backupDir(settings BackupSettings) (string, error) {
	dir := strings.TrimSpace(settings.Dir)
	if dir == "" {
		dir = filepath.Join(filepath.Dir(s.DBPath), "backups")
	}
	if !filepath.IsAbs(dir) {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return "", err
		}
		dir = abs
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return dir, nil
}

// CreateBackup 打一份备份包：库文件 + root.key（可选） + manifest.json（计数/SHA）。
// kind=manual|auto 仅写入文件名与 manifest，不影响恢复方式。
// 注意：SQLite WAL 模式下直接拷主库文件会丢未落盘写（-wal）。这里先 checkpoint 再拷。
func (s *Service) CreateBackup(actor, kind string) (*BackupInfo, error) {
	s.backupMu.Lock()
	defer s.backupMu.Unlock()

	if !s.Unlocked() {
		return nil, errors.New("未解锁：创建备份前请先解锁")
	}
	settings, err := s.GetBackupSettings()
	if err != nil {
		return nil, err
	}
	dir, err := s.backupDir(settings)
	if err != nil {
		return nil, err
	}
	// WAL 落盘，避免拷到旧主库
	if _, err := s.DB.Checkpoint(); err != nil {
		return nil, fmt.Errorf("落盘主库失败: %w", err)
	}
	dbBytes, err := os.ReadFile(s.DBPath)
	if err != nil {
		return nil, fmt.Errorf("读取数据库失败: %w", err)
	}
	now := crypto.NowUnix()
	stamp := time.Unix(now, 0).Format("20060102-150405")
	if kind != "auto" {
		kind = "manual"
	}
	name := fmt.Sprintf("mykey-%s-%s.zip", stamp, kind)
	path := filepath.Join(dir, name)

	var rootKeyBytes []byte
	if settings.IncludeRoot && s.RootKeyPath != "" {
		rootKeyBytes, _ = os.ReadFile(s.RootKeyPath)
	}
	dbHash := sha256.Sum256(dbBytes)
	manifest := map[string]any{
		"app":          "mykey",
		"format":       1,
		"created_at":   now,
		"kind":         kind,
		"db_file":      filepath.Base(s.DBPath),
		"db_sha256":    hex.EncodeToString(dbHash[:]),
		"db_bytes":     len(dbBytes),
		"has_root_key": len(rootKeyBytes) > 0,
		"note":         "恢复：用 mykey backup restore <本文件>（保持同目录成对恢复 db+root.key）",
	}
	mb, _ := json.MarshalIndent(manifest, "", "  ")

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	writeFile := func(fname string, data []byte, perm uint32) error {
		h := &zip.FileHeader{Name: fname, Method: zip.Deflate}
		h.SetMode(os.FileMode(perm))
		h.Modified = time.Unix(now, 0)
		w, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	}
	if err := writeFile(filepath.Base(s.DBPath), dbBytes, 0o600); err != nil {
		return nil, err
	}
	if len(rootKeyBytes) > 0 {
		if err := writeFile(filepath.Base(s.RootKeyPath), rootKeyBytes, 0o600); err != nil {
			return nil, err
		}
	}
	if err := writeFile("manifest.json", mb, 0o644); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		return nil, err
	}
	_ = s.DB.SetMeta(metaBackupLastManual, []byte(fmt.Sprint(now)))
	if kind == "auto" {
		_ = s.DB.SetMeta(metaBackupLastAuto, []byte(fmt.Sprint(now)))
	}
	_ = s.DB.Audit(actor, "backup.create", name, now)
	// 轮转保留：最多 Keep 份，超出的旧备份自动删除（见 pruneBackups）
	_ = s.pruneBackups(settings, dir)

	sum := sha256.Sum256(buf.Bytes())
	fi, _ := os.Stat(path)
	var mtime int64
	if fi != nil {
		mtime = fi.ModTime().Unix()
	}
	return &BackupInfo{Name: name, Path: path, Size: int64(buf.Len()), CreatedAt: mtime, SHA256: hex.EncodeToString(sum[:]), Kind: kind}, nil
}

// ListBackups 列出备份目录下全部 mykey-*.zip，按时间倒序。
func (s *Service) ListBackups() ([]BackupInfo, error) {
	settings, err := s.GetBackupSettings()
	if err != nil {
		return nil, err
	}
	dir, err := s.backupDir(settings)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := make([]BackupInfo, 0)
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "mykey-") || !strings.HasSuffix(e.Name(), ".zip") {
			continue
		}
		full := filepath.Join(dir, e.Name())
		fi, err := os.Stat(full)
		if err != nil {
			continue
		}
		kind := "manual"
		if strings.Contains(e.Name(), "-auto.zip") {
			kind = "auto"
		}
		out = append(out, BackupInfo{Name: e.Name(), Path: full, Size: fi.Size(), CreatedAt: fi.ModTime().Unix(), Kind: kind})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out, nil
}

// ReadBackup 读取一份备份原始字节（供下载接口流式写出前先校验大小）。
func (s *Service) ReadBackup(name string) ([]byte, string, error) {
	settings, err := s.GetBackupSettings()
	if err != nil {
		return nil, "", err
	}
	dir, err := s.backupDir(settings)
	if err != nil {
		return nil, "", err
	}
	clean := filepath.Base(name)
	path := filepath.Join(dir, clean)
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	return b, path, nil
}

// DeleteBackup 删除一份备份（仅限备份目录内的 mykey-*.zip，防目录穿越）。
func (s *Service) DeleteBackup(actor, name string) error {
	settings, err := s.GetBackupSettings()
	if err != nil {
		return err
	}
	dir, err := s.backupDir(settings)
	if err != nil {
		return err
	}
	clean := filepath.Base(name)
	if clean != name || !strings.HasPrefix(clean, "mykey-") || !strings.HasSuffix(clean, ".zip") {
		return errors.New("无效的备份文件名")
	}
	path := filepath.Join(dir, clean)
	if err := os.Remove(path); err != nil {
		return err
	}
	_ = s.DB.Audit(actor, "backup.delete", clean, crypto.NowUnix())
	return nil
}

// pruneBackups 轮转：只保留最近 Keep 份（manual 与 auto 合并计数，按时间倒序），
// 超出份数的文件从最旧开始删除，确保目录里备份总数恒不超过 Keep。
func (s *Service) pruneBackups(settings BackupSettings, dir string) error {
	keep := settings.Keep
	if keep < 1 {
		keep = 1
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	type bak struct {
		name string
		mod  int64
	}
	var list []bak
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "mykey-") || !strings.HasSuffix(e.Name(), ".zip") {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		list = append(list, bak{e.Name(), fi.ModTime().Unix()})
	}
	// 新→旧
	sort.Slice(list, func(i, j int) bool {
		if list[i].mod != list[j].mod {
			return list[i].mod > list[j].mod
		}
		return list[i].name > list[j].name
	})
	for i := keep; i < len(list); i++ {
		_ = os.Remove(filepath.Join(dir, list[i].name))
	}
	return nil
}

// MaybeAutoBackup 若开启自动备份且距上次已超过间隔，自动打一份。
// 由 Web 的每次解锁/列表请求顺带调用（带锁与去重），不另起后台线程。
func (s *Service) MaybeAutoBackup(actor string) {
	settings, err := s.GetBackupSettings()
	if err != nil || !settings.Enabled {
		return
	}
	s.backupAutoMu.Lock()
	defer s.backupAutoMu.Unlock()
	now := crypto.NowUnix()
	if s.backupLastAutoAttempt > 0 && now-s.backupLastAutoAttempt < 60 {
		return // 一分钟内只尝试一次，避免高频请求反复落盘
	}
	s.backupLastAutoAttempt = now
	last := int64(0)
	if raw, ok, err := s.DB.GetMeta(metaBackupLastAuto); err == nil && ok {
		fmt.Sscan(string(raw), &last)
	}
	if last == 0 {
		if raw, ok, err := s.DB.GetMeta(metaBackupLastManual); err == nil && ok {
			fmt.Sscan(string(raw), &last)
		}
	}
	if last > 0 && now-last < int64(settings.IntervalHours)*3600 {
		return
	}
	_, _ = s.CreateBackup(actor, "auto")
}

// RestoreBackup 从备份包恢复 db（与 root.key 成对）。必须在**未解锁或已确认覆盖**时调用：
// 调用方（main.go）负责先关服务再开新 Service 指向目标路径。这里仅做文件校验与替换，
// 并在替换前把当前库另存为 .pre-restore 兜底。
func (s *Service) RestoreBackup(zipPath string) error {
	s.backupMu.Lock()
	defer s.backupMu.Unlock()
	data, err := os.ReadFile(zipPath)
	if err != nil {
		return err
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return fmt.Errorf("备份包损坏: %w", err)
	}
	var dbData, rootData []byte
	for _, f := range zr.File {
		base := filepath.Base(f.Name)
		if base == "manifest.json" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		b, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			return err
		}
		if strings.HasSuffix(base, ".db") {
			dbData = b
		} else if base == "root.key" {
			rootData = b
		}
	}
	if len(dbData) == 0 {
		return errors.New("备份包中没有数据库文件")
	}
	// 兜底：当前库先备份一份 .pre-restore
	if cur, err := os.ReadFile(s.DBPath); err == nil {
		_ = os.WriteFile(s.DBPath+".pre-restore", cur, 0o600)
	}
	if err := os.WriteFile(s.DBPath, dbData, 0o600); err != nil {
		return err
	}
	if len(rootData) > 0 && s.RootKeyPath != "" {
		_ = os.WriteFile(s.RootKeyPath, rootData, 0o600)
	}
	_ = s.DB.Audit("you", "backup.restore", filepath.Base(zipPath), crypto.NowUnix())
	return nil
}

var _ = store.ErrNotFound
