package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	who "github.com/iGentAI/who-sdk/go"
)

type codexStore struct {
	*who.FileStore
	mu sync.Mutex
}

func openStore(dataDir string) (*codexStore, error) {
	file, err := who.NewFileStore(dataDir)
	if err != nil {
		return nil, err
	}
	return &codexStore{FileStore: file}, nil
}

// The SDK and JavaScript runtime use the same mailbox and pin files. Write only
// changes represented by SDK state so the manual package keeps its routing data.
func (s *codexStore) readState() (who.StoreState, []byte, error) {
	data, err := os.ReadFile(s.StatePath)
	if errors.Is(err, os.ErrNotExist) {
		data, err = []byte("{}"), nil
	}
	if err != nil {
		return who.StoreState{}, nil, err
	}
	state := who.StoreState{Mailboxes: map[string]who.LocalMailbox{}, PeerPins: map[string]who.PeerPin{}}
	if err := json.Unmarshal(data, &state); err != nil {
		return who.StoreState{}, nil, fmt.Errorf("invalid Who mailbox state: %w", err)
	}
	if state.Mailboxes == nil {
		state.Mailboxes = map[string]who.LocalMailbox{}
	}
	if state.PeerPins == nil {
		state.PeerPins = map[string]who.PeerPin{}
	}
	return state, data, nil
}

func (s *codexStore) LoadState() (who.StoreState, error) {
	state, _, err := s.readState()
	return state, err
}

func (s *codexStore) SaveState(state who.StoreState) error {
	_, err := s.UpdateState(func(old *who.StoreState) bool {
		*old = state
		return true
	})
	return err
}

func (s *codexStore) UpdateState(update func(*who.StoreState) bool) (who.StoreState, error) {
	return s.update(update, "", "")
}

// The Go SDK does not model pinnedConversationId. Add it to the same atomic
// write as registration or an explicit pin, preserving other runtimes' fields.
func (s *codexStore) update(update func(*who.StoreState) bool, thread, code string) (who.StoreState, error) {
	if thread == "" {
		return s.modify(update, nil)
	}
	return s.modify(update, func(before, merged []byte) ([]byte, error) {
		return pinDocument(before, merged, thread, code)
	})
}

func (s *codexStore) modify(update func(*who.StoreState) bool, edit func([]byte, []byte) ([]byte, error)) (who.StoreState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lock := s.StatePath + ".lockdir"
	deadline := time.Now().Add(s.LockTimeout)
	for {
		err := os.Mkdir(lock, 0o700)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrExist) {
			return who.StoreState{}, err
		}
		if info, statErr := os.Lstat(lock); statErr == nil && time.Since(info.ModTime()) > 15*time.Second {
			_ = os.Remove(lock)
			continue
		}
		if time.Now().After(deadline) {
			return who.StoreState{}, errors.New("timed out acquiring the Who mailbox state lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
	defer os.Remove(lock)
	state, stored, err := s.readState()
	if err != nil {
		return state, err
	}
	before, err := json.Marshal(state)
	if err != nil || !update(&state) {
		return state, err
	}
	after, err := json.Marshal(state)
	if err != nil {
		return state, err
	}
	merged, err := mergeState(before, after, stored)
	if err != nil {
		return state, err
	}
	if edit != nil {
		merged, err = edit(stored, merged)
		if err != nil {
			return state, err
		}
	}
	f, err := os.CreateTemp(s.DataDir, ".mailboxes-*.json")
	if err != nil {
		return state, err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(append(merged, '\n'))
	if err := errors.Join(err, f.Close()); err != nil {
		return state, err
	}
	return state, os.Rename(f.Name(), s.StatePath)
}

func mergeState(before, after, stored json.RawMessage) (json.RawMessage, error) {
	stored = bytes.TrimSpace(stored)
	if bytes.Equal(before, after) && len(stored) != 0 {
		return stored, nil
	}
	if len(before) == 0 || before[0] != '{' || len(after) == 0 || after[0] != '{' ||
		len(stored) == 0 || stored[0] != '{' {
		return after, nil
	}
	var old, next, raw map[string]json.RawMessage
	if err := errors.Join(json.Unmarshal(before, &old), json.Unmarshal(after, &next), json.Unmarshal(stored, &raw)); err != nil {
		return nil, err
	}
	for key := range old {
		if _, exists := next[key]; !exists {
			delete(raw, key)
		}
	}
	for key, value := range next {
		merged, err := mergeState(old[key], value, raw[key])
		if err != nil {
			return nil, err
		}
		raw[key] = merged
	}
	return json.Marshal(raw)
}

const keychainService = "ai.igent.who"

var keychainCode = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)

func (s *codexStore) keychainAccount(code string) string {
	flag := os.Getenv("WHO_DISABLE_KEYCHAIN")
	if runtime.GOOS != "darwin" || flag == "1" || strings.EqualFold(flag, "true") || !keychainCode.MatchString(code) {
		return ""
	}
	digest := sha256.Sum256([]byte(s.DataDir))
	return hex.EncodeToString(digest[:5]) + ":mailbox_keys:" + code
}

func keychainRead(account string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/security", "find-generic-password", "-s", keychainService, "-a", account, "-w").Output()
	if err != nil {
		return nil, err
	}
	out = bytes.TrimSpace(out)
	if !bytes.HasPrefix(out, []byte("{")) {
		if decoded, err := hex.DecodeString(string(out)); err == nil {
			return decoded, nil
		}
	}
	return out, nil
}

func (s *codexStore) GetKeys(code string) (*who.MailboxKeys, error) {
	if account := s.keychainAccount(code); account != "" {
		if raw, err := keychainRead(account); err == nil {
			var keys who.MailboxKeys
			if err := json.Unmarshal(raw, &keys); err != nil {
				return nil, errors.New("invalid Who keychain entry")
			}
			return &keys, nil
		}
	}
	return s.FileStore.GetKeys(code)
}

func (s *codexStore) SetKeys(code string, keys who.MailboxKeys) (string, error) {
	account := s.keychainAccount(code)
	if account == "" {
		return s.FileStore.SetKeys(code, keys)
	}
	raw, err := json.Marshal(keys)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/security", "-i")
	// Pass the secret over stdin. The account and service are validated identifiers.
	cmd.Stdin = strings.NewReader(fmt.Sprintf("add-generic-password -U -s %q -a %q -X %q\n", keychainService, account, hex.EncodeToString(raw)))
	if err := cmd.Run(); err != nil {
		return "", errors.New("cannot write to the Who keychain")
	}
	check, err := keychainRead(account)
	if err != nil || !bytes.Equal(raw, check) {
		return "", errors.New("cannot verify the Who keychain write")
	}
	_ = s.FileStore.DeleteKeys(code)
	return "keychain", nil
}

func (s *codexStore) DeleteKeys(code string) error {
	if account := s.keychainAccount(code); account != "" {
		if _, err := keychainRead(account); err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := exec.CommandContext(ctx, "/usr/bin/security", "delete-generic-password", "-s", keychainService, "-a", account).Run(); err != nil {
				return errors.New("cannot remove the Who keychain entry")
			}
		}
	}
	return s.FileStore.DeleteKeys(code)
}
