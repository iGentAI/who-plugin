package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	pluginRepositoryURL     = "https://github.com/iGentAI/who-plugin"
	updateCacheFilename     = "plugin-update.json"
	updateCacheMaxAge       = 7 * 24 * time.Hour
	updateCacheWriteMinWait = time.Hour
)

var semverRe = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$`)

type parsedSemver struct {
	major int
	minor int
	patch int
	pre   []string
	raw   string
}

func parseSemver(raw string) (*parsedSemver, bool) {
	trimmed := strings.TrimSpace(raw)
	m := semverRe.FindStringSubmatch(trimmed)
	if m == nil {
		return nil, false
	}
	maj, err1 := strconv.Atoi(m[1])
	min, err2 := strconv.Atoi(m[2])
	pat, err3 := strconv.Atoi(m[3])
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, false
	}
	var pre []string
	if m[4] != "" {
		pre = strings.Split(m[4], ".")
	}
	return &parsedSemver{major: maj, minor: min, patch: pat, pre: pre, raw: trimmed}, true
}

func compareSemver(a, b *parsedSemver) int {
	if a.major != b.major {
		if a.major < b.major {
			return -1
		}
		return 1
	}
	if a.minor != b.minor {
		if a.minor < b.minor {
			return -1
		}
		return 1
	}
	if a.patch != b.patch {
		if a.patch < b.patch {
			return -1
		}
		return 1
	}
	if len(a.pre) == 0 && len(b.pre) == 0 {
		return 0
	}
	if len(a.pre) == 0 {
		return 1
	}
	if len(b.pre) == 0 {
		return -1
	}
	n := len(a.pre)
	if len(b.pre) > n {
		n = len(b.pre)
	}
	for i := 0; i < n; i++ {
		if i >= len(a.pre) {
			return -1
		}
		if i >= len(b.pre) {
			return 1
		}
		ai, bi := a.pre[i], b.pre[i]
		if ai == bi {
			continue
		}
		aNum, aErr := strconv.Atoi(ai)
		bNum, bErr := strconv.Atoi(bi)
		if aErr == nil && bErr == nil {
			if aNum < bNum {
				return -1
			}
			return 1
		}
		if (aErr == nil) != (bErr == nil) {
			if aErr == nil {
				return -1
			}
			return 1
		}
		if ai < bi {
			return -1
		}
		return 1
	}
	return 0
}

type pluginUpdateCache struct {
	Latest         string `json:"latest,omitempty"`
	MinSupported   string `json:"minSupported,omitempty"`
	CheckedAt      string `json:"checkedAt,omitempty"`
	LastNotifiedAt string `json:"lastNotifiedAt,omitempty"`
}

type pluginUpdateInfo struct {
	Current        string `json:"current"`
	Latest         string `json:"latest,omitempty"`
	MinSupported   string `json:"minSupported,omitempty"`
	Outdated       bool   `json:"outdated"`
	Required       bool   `json:"required"`
	UpgradeCommand string `json:"upgradeCommand"`
	CheckedAt      string `json:"checkedAt,omitempty"`
}

type updateTracker struct {
	mu           sync.Mutex
	dataDir      string
	current      string
	latest       string
	minSupported string
	checkedAt    time.Time
	lastNotified string
}

func updateCheckDisabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("WHO_NO_UPDATE_CHECK")))
	return v == "1" || v == "true" || v == "yes"
}

func newUpdateTracker(dataDir, current string) *updateTracker {
	t := &updateTracker{dataDir: dataDir, current: current}
	if dataDir != "" {
		if raw, err := os.ReadFile(filepath.Join(dataDir, updateCacheFilename)); err == nil {
			var cached pluginUpdateCache
			if json.Unmarshal(raw, &cached) == nil {
				if p, ok := parseSemver(cached.Latest); ok {
					t.latest = p.raw
				}
				if p, ok := parseSemver(cached.MinSupported); ok {
					t.minSupported = p.raw
				}
				if ts, err := time.Parse(time.RFC3339, cached.CheckedAt); err == nil {
					t.checkedAt = ts
				}
				t.lastNotified = cached.LastNotifiedAt
			}
		}
	}
	return t
}

func (t *updateTracker) observe(h http.Header) {
	if t == nil || h == nil || updateCheckDisabled() {
		return
	}
	latestP, latestOK := parseSemver(h.Get("X-Who-Latest-Plugin"))
	minP, minOK := parseSemver(h.Get("X-Who-Min-Plugin"))
	if !latestOK && !minOK {
		return
	}
	now := time.Now().UTC()

	t.mu.Lock()
	nextLatest := t.latest
	if latestOK {
		nextLatest = latestP.raw
	}
	nextMin := t.minSupported
	if minOK {
		nextMin = minP.raw
	}
	unchanged := nextLatest == t.latest && nextMin == t.minSupported && !t.checkedAt.IsZero() && now.Sub(t.checkedAt) < updateCacheWriteMinWait
	if unchanged {
		t.mu.Unlock()
		return
	}
	t.latest = nextLatest
	t.minSupported = nextMin
	t.checkedAt = now
	cache := pluginUpdateCache{
		Latest:         t.latest,
		MinSupported:   t.minSupported,
		CheckedAt:      now.Format(time.RFC3339),
		LastNotifiedAt: t.lastNotified,
	}
	dir := t.dataDir
	t.mu.Unlock()

	if dir != "" {
		if b, err := json.MarshalIndent(cache, "", "  "); err == nil {
			_ = os.MkdirAll(dir, 0o700)
			tmp := filepath.Join(dir, updateCacheFilename+".tmp")
			if os.WriteFile(tmp, append(b, '\n'), 0o600) == nil {
				_ = os.Rename(tmp, filepath.Join(dir, updateCacheFilename))
			}
		}
	}
}

func (t *updateTracker) status() *pluginUpdateInfo {
	if t == nil || updateCheckDisabled() {
		return nil
	}
	cur, ok := parseSemver(t.current)
	if !ok {
		return nil
	}
	t.mu.Lock()
	latestStr, minStr, checkedAt := t.latest, t.minSupported, t.checkedAt
	t.mu.Unlock()

	if !checkedAt.IsZero() && time.Since(checkedAt) > updateCacheMaxAge {
		return nil
	}
	latestP, latestOK := parseSemver(latestStr)
	minP, minOK := parseSemver(minStr)
	if !latestOK && !minOK {
		return nil
	}
	required := minOK && compareSemver(cur, minP) < 0
	outdated := required || (latestOK && compareSemver(cur, latestP) < 0)
	info := &pluginUpdateInfo{
		Current:        cur.raw,
		Outdated:       outdated,
		Required:       required,
		UpgradeCommand: "Update Who in Codex Plugins or reinstall from " + pluginRepositoryURL,
	}
	if latestOK {
		info.Latest = latestP.raw
	}
	if minOK {
		info.MinSupported = minP.raw
	}
	if !checkedAt.IsZero() {
		info.CheckedAt = checkedAt.Format(time.RFC3339)
	}
	return info
}

type versionCapturingRoundTripper struct {
	base    http.RoundTripper
	tracker *updateTracker
}

func (rt *versionCapturingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	base := rt.base
	if base == nil {
		base = http.DefaultTransport
	}
	resp, err := base.RoundTrip(req)
	if resp != nil && rt.tracker != nil {
		rt.tracker.observe(resp.Header)
	}
	return resp, err
}

func (t *updateTracker) wrap(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &versionCapturingRoundTripper{base: base, tracker: t}
}
