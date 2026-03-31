# key-manager

Небольшой in-memory менеджер ключей для приложений, которые подписывают и проверяют данные.

Он загружает ключи из вашей реализации storage, парсит их через вашу реализацию parser, хранит атомарный snapshot в памяти и может периодически обновлять ключи в фоне.

## Как это работает

- Реализуйте `KeyStorage`, который возвращает:
  - карту публичных ключей (`keyID -> PEM bytes`)
  - активный приватный ключ (`PEM bytes`)
  - ID активного ключа
- Реализуйте `KeyParser`, который парсит PEM bytes в `crypto.PublicKey` и `crypto.PrivateKey`.
- Создайте менеджер через `keymanager.New(...)`.
- Используйте `ActivePublicKey()`, `PrivateKey()`, `PublicKeys()` и `PublicKeysPem()` в приложении.
- При необходимости вызывайте `RefreshKeys(ctx)` вручную. Фоновое обновление включается, если `Config.RefreshTime != 0`.

## Пример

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
