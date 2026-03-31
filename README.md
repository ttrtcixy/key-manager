# key-manager

[Russian](./README.ru.md)

Is a small in-memory key manager for applications that sign and verify data.

It loads keys from your storage implementation, parses them with your parser implementation, keeps an atomic snapshot in memory, and can refresh keys periodically in the background.

## How it works

- Define a `KeyStorage` implementation that returns:
  - map of public keys (`keyID -> PEM bytes`)
  - active private key (`PEM bytes`)
  - active key ID
- Define a `KeyParser` implementation that parses PEM bytes into `crypto.PublicKey` and `crypto.PrivateKey`.
- Create the manager with `keymanager.New(...)`.
- Use `ActivePublicKey()`, `PrivateKey()`, `PublicKeys()`, and `PublicKeysPem()` in your app.
- Optionally call `RefreshKeys(ctx)` manually. Background refresh is enabled when `Config.RefreshTime != 0`.

## Example

```go
package main

import (
	"context"
	"crypto"
	"log/slog"
	"time"

	keymanager "github.com/ttrtcixy/key-manager"
)

type parser struct{}

func (p *parser) ParsePublic(data []byte) (crypto.PublicKey, error) {
	// Parse PEM here.
	return struct{}{}, nil
}

func (p *parser) ParsePrivate(data []byte) (crypto.PrivateKey, error) {
	// Parse PEM here.
	return struct{}{}, nil
}

type storage struct{}

func (s *storage) GetPublicKeys(ctx context.Context) (*keymanager.Keys, error) {
	return &keymanager.Keys{
		PublicKeys: map[string][]byte{
			"kid-1": []byte("-----BEGIN PUBLIC KEY-----..."),
		},
		ActivePrivateKey: []byte("-----BEGIN PRIVATE KEY-----..."),
		ActiveKeyID:      "kid-1",
	}, nil
}

func main() {
	ctx := context.Background()

	km, err := keymanager.New(
		ctx,
		slog.Default(),
		&storage{},
		&parser{},
		&keymanager.Config{RefreshTime: 10 * time.Minute},
	)
	if err != nil {
		panic(err)
	}

	publicKey, keyID, err := km.ActivePublicKey()
	if err != nil {
		panic(err)
	}

	_ = publicKey
	_ = keyID
	_ = km.PrivateKey()
}
```
