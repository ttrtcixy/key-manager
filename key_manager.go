package keymanager

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

type KeyParser interface {
	ParsePublic(data []byte) (crypto.PublicKey, error)
	ParsePrivate(data []byte) (crypto.PrivateKey, error)
}

type KeyStorage interface {
	GetPublicKeys(ctx context.Context) (*Keys, error)
}

type Config struct {
	RefreshInterval time.Duration `env:"KEY_MANAGER_REFRESH_INTERVAL"`
}

type Snapshot struct { // 6 machine word
	publicKeys    map[string]crypto.PublicKey
	publicKeysRaw map[string][]byte
	activeKeyID   string
	privateKey    crypto.PrivateKey
}

type KeyManager struct {
	cfg       *Config
	log       *slog.Logger
	refreshMu sync.Mutex

	snapshot atomic.Pointer[Snapshot]

	keyStorage KeyStorage
	keyParser  KeyParser
}

type Keys struct {
	PublicKeys       map[string][]byte
	ActivePrivateKey []byte
	ActiveKeyID      string
}

const baseRefreshTimeout = 1 * time.Hour

func New(
	ctx context.Context,
	log *slog.Logger,
	keyStorage KeyStorage,
	parser KeyParser,
	cfg *Config,
) (*KeyManager, error) {
	const op = "keymanager.New"

	if log == nil {
		log = slog.New(slog.NewJSONHandler(os.Stderr, nil))
	}

	if cfg == nil {
		cfg = &Config{RefreshInterval: baseRefreshTimeout}
	}

	km := &KeyManager{
		cfg:        cfg,
		log:        log,
		refreshMu:  sync.Mutex{},
		keyStorage: keyStorage,
		keyParser:  parser,
	}

	if err := km.RefreshKeys(ctx); err != nil {
		return nil, fmt.Errorf("%s -> %w", op, err)
	}

	if cfg.RefreshInterval != 0 {
		go km.refreshTask(ctx)
	}

	return km, nil
}

func (m *KeyManager) getSnapshot() *Snapshot {
	return m.snapshot.Load()
}

func (m *KeyManager) PrivateKey() crypto.PrivateKey {
	return m.getSnapshot().privateKey
}

func (m *KeyManager) PublicKeys() map[string]crypto.PublicKey {
	return m.getSnapshot().publicKeys
}

func (m *KeyManager) PublicKeysPem() map[string][]byte {
	return m.getSnapshot().publicKeysRaw
}

func (m *KeyManager) ActivePublicKeyID() string {
	return m.getSnapshot().activeKeyID
}

func (m *KeyManager) ActivePublicKey() (crypto.PublicKey, string, error) {
	s := m.getSnapshot()

	key, ok := s.publicKeys[s.activeKeyID]
	if !ok {
		return nil, "", errors.New("active public key not found in current snapshot")
	}

	return key, s.activeKeyID, nil
}

func (m *KeyManager) GetState() *Snapshot {
	return m.getSnapshot()
}

// todo allert if KeyStorage fell and no new keys arrive
func (m *KeyManager) RefreshKeys(ctx context.Context) (err error) {
	const op = "keymanager.RefreshKeys"

	// block so that several goroutines do not start updating at the same time
	m.refreshMu.Lock()
	defer m.refreshMu.Unlock()

	keys, err := m.keyStorage.GetPublicKeys(ctx)
	if err != nil {
		return fmt.Errorf("%s - get key error -> %w", op, err)
	}

	if keys.ActiveKeyID == "" {
		return fmt.Errorf("%s - invalid public key id -> %w", op, err)
	}

	if len(keys.PublicKeys) == 0 {
		return fmt.Errorf("%s - no public keys -> %w", op, err)
	}

	if len(keys.ActivePrivateKey) == 0 {
		return fmt.Errorf("%s - no private key -> %w", op, err)
	}

	// todo decrypt key
	//unhashPrivateKey :=

	newSnapshot := &Snapshot{
		publicKeys:    make(map[string]crypto.PublicKey),
		publicKeysRaw: make(map[string][]byte),
		activeKeyID:   "",
		privateKey:    nil,
	}

	privateKey, err := m.keyParser.ParsePrivate(keys.ActivePrivateKey)
	if err != nil {
		return fmt.Errorf("%s - parse private key error -> %w", op, err)
	}

	newSnapshot.privateKey = privateKey

	var publicKey crypto.PublicKey

	for k, v := range keys.PublicKeys {
		publicKey, err = m.keyParser.ParsePublic(v)
		if err != nil {
			return fmt.Errorf("%s - parse public key error [%s] -> %w", op, k, err)
		}

		newSnapshot.publicKeys[k] = publicKey
	}

	newSnapshot.activeKeyID = keys.ActiveKeyID
	newSnapshot.publicKeysRaw = keys.PublicKeys

	m.snapshot.Store(newSnapshot)
	m.log.LogAttrs(ctx, slog.LevelDebug, "Success update keys")

	return nil
}

func (m *KeyManager) refreshTask(
	ctx context.Context,
) { // todo переделать, так как возможны проблемы из за неактуальных ключей
	const op = "keymanager.refreshTask"

	ticker := time.NewTicker(m.cfg.RefreshInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			fCtx, cancel := context.WithTimeout(ctx, time.Minute*2)

			if err := m.RefreshKeys(fCtx); err != nil {
				m.log.LogAttrs(ctx, slog.LevelError, "failed to refresh keys",
					slog.String("op", op),
					slog.String("error", err.Error()),
					slog.String("re_update_via", m.cfg.RefreshInterval.String()))
			}

			cancel()
		case <-ctx.Done():
			return
		}
	}
}
