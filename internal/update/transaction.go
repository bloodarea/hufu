// transaction.go installs only files declared by a validated manifest and
// journals the code replacement. Data, user configuration and immutable launchers are untouched.
package update

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/bloodarea/hufu/internal/version"
)

const journalName = ".hufu-update-pending"
const resultName = ".hufu-update-result.json"

type change struct {
	Name     string
	Old, New bool
}
type transaction struct {
	root, stage string
	changes     []change
}

func checkedStage(root, base string) (string, error) {
	if !strings.HasPrefix(base, ".hufu-update-") || filepath.Base(base) != base || strings.ContainsAny(base, "/\\:") {
		return "", errors.New("update_stage_invalid")
	}
	if len(base) <= len(".hufu-update-") {
		return "", errors.New("update_stage_invalid")
	}
	s := filepath.Join(root, base)
	fi, e := os.Lstat(s)
	if e != nil || !fi.IsDir() || isReparse(s, fi) {
		return "", errors.New("update_stage_invalid")
	}
	return s, nil
}
func loadPlan(stage string) (Plan, error) {
	var p Plan
	f, e := os.Open(filepath.Join(stage, "plan.json"))
	if e != nil {
		return p, e
	}
	defer f.Close()
	b, e := readBounded(f, maxMeta)
	if e != nil {
		return p, e
	}
	e = json.Unmarshal(b, &p)
	if e != nil || !validHash(p.SHA256) || p.DataVersion <= 0 {
		return p, errors.New("update_plan_invalid")
	}
	c, e := version.Compare(p.Target, p.Current)
	if e != nil || c <= 0 {
		return p, errors.New("update_plan_invalid")
	}
	return p, nil
}
func fileExists(p string) bool { _, e := os.Stat(p); return e == nil }
func writeNew(p string, b []byte) error {
	f, e := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	return errors.Join(e, f.Close())
}
func readCurrent(root string, p Plan) (Manifest, error) {
	m, e := readManifest(filepath.Join(root, manifestName))
	if e != nil {
		return m, e
	}
	if e = m.validate(p.Current, p.DataVersion); e != nil {
		return m, e
	}
	return m, nil
}
func install(root, stage string, p Plan) (transaction, error) {
	tx := transaction{root: root, stage: stage}
	old, e := readCurrent(root, p)
	if e != nil {
		return tx, e
	}
	sum, e := hashFile(filepath.Join(stage, "package.zip"))
	if e != nil || sum != p.SHA256 {
		return tx, errors.New("update_checksum_failed")
	}
	verified := filepath.Join(stage, "verified")
	if e = os.Mkdir(verified, 0700); e != nil {
		return tx, e
	}
	next, e := extract(filepath.Join(stage, "package.zip"), verified, p.Target, p.DataVersion)
	if e != nil {
		return tx, e
	}
	// Only replace files still identical to the installed distribution. This also
	// makes stale/modified installations fail closed rather than overwrite user edits.
	if e = verifyFiles(root, old, append(append([]string{}, old.Replace...), desktopExe, "hufu.exe", helperName)); e != nil {
		return tx, e
	}
	oldSet, newSet := map[string]bool{}, map[string]bool{}
	for _, n := range old.Replace {
		oldSet[n] = true
	}
	for _, n := range next.Replace {
		newSet[n] = true
	}
	all := map[string]bool{manifestName: true}
	for n := range oldSet {
		all[n] = true
	}
	for n := range newSet {
		all[n] = true
	}
	names := make([]string, 0, len(all))
	for n := range all {
		if n != manifestName {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	names = append(names, manifestName)
	for _, n := range names {
		dst, e := safePath(root, n)
		if e != nil {
			return tx, e
		}
		o, v := oldSet[n], newSet[n]
		if n == manifestName {
			o, v = true, true
		}
		if !o && fileExists(dst) {
			return tx, errors.New("update_existing_file_conflict")
		}
		if o && !fileExists(dst) {
			return tx, errors.New("update_file_missing")
		}
		tx.changes = append(tx.changes, change{n, o, v})
	}
	// The package was verified as published. The installed inventory records the
	// retained launchers/config example rather than pretending they were replaced.
	for n := range next.Files {
		if !replaceable(n) {
			if h, ok := old.Files[n]; ok {
				next.Files[n] = h
			}
		}
	}
	b, e := json.MarshalIndent(next, "", "  ")
	if e != nil {
		return tx, e
	}
	if e = os.WriteFile(filepath.Join(verified, manifestName), b, 0600); e != nil {
		return tx, e
	}
	if e = os.Mkdir(filepath.Join(stage, "previous"), 0700); e != nil {
		return tx, e
	}
	j, _ := json.Marshal(tx.changes)
	if e = writeNew(filepath.Join(stage, "changes.json"), j); e != nil {
		return tx, e
	}
	if e = writeNew(filepath.Join(root, journalName), []byte(filepath.Base(stage))); e != nil {
		return tx, e
	}
	// Journal exists before first rename; the native host refuses to load a
	// partially installed DLL set. If killed mid-transaction, recover from this journal.
	for _, c := range tx.changes {
		dst, _ := safePath(root, c.Name)
		previous := filepath.Join(stage, "previous", filepath.FromSlash(c.Name))
		src := filepath.Join(verified, filepath.FromSlash(c.Name))
		if c.Old {
			if e = os.MkdirAll(filepath.Dir(previous), 0700); e != nil {
				break
			}
			if e = os.Rename(dst, previous); e != nil {
				break
			}
		}
		if c.New {
			if e = os.MkdirAll(filepath.Dir(dst), 0700); e != nil {
				break
			}
			if e = os.Rename(src, dst); e != nil {
				break
			}
		}
	}
	if e != nil {
		return tx, errors.Join(e, tx.rollback())
	}
	if e = verifyFiles(root, next, next.Replace); e != nil {
		return tx, errors.Join(e, tx.rollback())
	}
	if e = os.Remove(filepath.Join(root, journalName)); e != nil {
		return tx, errors.Join(e, tx.rollback())
	}
	return tx, nil
}
func (tx transaction) rollback() error {
	var failure error
	// Re-establish journal when rolling back after a failed restart.
	marker := filepath.Join(tx.root, journalName)
	if !fileExists(marker) {
		if e := writeNew(marker, []byte(filepath.Base(tx.stage))); e != nil {
			return e
		}
	}
	for i := len(tx.changes) - 1; i >= 0; i-- {
		c := tx.changes[i]
		dst, e := safePath(tx.root, c.Name)
		if e != nil {
			failure = errors.Join(failure, e)
			continue
		}
		previous := filepath.Join(tx.stage, "previous", filepath.FromSlash(c.Name))
		src := filepath.Join(tx.stage, "verified", filepath.FromSlash(c.Name))
		switch {
		case c.Old && fileExists(previous):
			if fileExists(dst) {
				if e = os.Remove(dst); e != nil {
					failure = errors.Join(failure, e)
					continue
				}
			}
			if e = os.Rename(previous, dst); e != nil {
				failure = errors.Join(failure, e)
			}
		case !c.Old && c.New && !fileExists(src) && fileExists(dst):
			if e = os.Remove(dst); e != nil {
				failure = errors.Join(failure, e)
			}
		}
	}
	if failure == nil {
		failure = os.Remove(marker)
	}
	return failure
}
func recoverTransaction(root string) error {
	b, e := os.ReadFile(filepath.Join(root, journalName))
	if e != nil || len(b) > 128 {
		return errors.New("update_recovery_unavailable")
	}
	stage, e := checkedStage(root, string(b))
	if e != nil {
		return e
	}
	p, e := loadPlan(stage)
	if e != nil {
		return e
	}
	var old Manifest
	if fileExists(filepath.Join(stage, "previous", manifestName)) {
		old, e = readManifest(filepath.Join(stage, "previous", manifestName))
	} else {
		old, e = readCurrent(root, p)
	}
	if e != nil || old.validate(p.Current, p.DataVersion) != nil {
		return errors.New("update_recovery_invalid")
	}
	f, e := os.Open(filepath.Join(stage, "changes.json"))
	if e != nil {
		return e
	}
	defer f.Close()
	b, e = readBounded(f, maxMeta)
	if e != nil {
		return e
	}
	var changes []change
	if json.Unmarshal(b, &changes) != nil || len(changes) == 0 || len(changes) > 10001 {
		return errors.New("update_recovery_invalid")
	}
	seen := map[string]bool{}
	for _, c := range changes {
		if !(replaceable(c.Name) || c.Name == manifestName) || seen[strings.ToLower(c.Name)] || (!c.Old && !c.New) {
			return errors.New("update_recovery_invalid")
		}
		seen[strings.ToLower(c.Name)] = true
		if c.Old && c.Name != manifestName && old.Files[c.Name] == "" {
			return errors.New("update_recovery_invalid")
		}
	}
	return (transaction{root: root, stage: stage, changes: changes}).rollback()
}
func recordResult(root, status string) {
	b, _ := json.Marshal(map[string]string{"status": status})
	p := filepath.Join(root, resultName)
	if fi, e := os.Lstat(p); e == nil && isReparse(p, fi) {
		return
	}
	_ = os.WriteFile(p, b, 0600)
}
