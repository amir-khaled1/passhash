# passhash

A small Go package for hashing and verifying passwords with
[argon2id](https://pkg.go.dev/golang.org/x/crypto/argon2).

- Two functions: `Hash` and `Verify`
- A random salt for every password
- Salt and parameters are stored in the hash string, so you only need to save one value
- Constant-time comparison

## Install

```bash
go get github.com/amir-khaled1/passhash
```

Requires Go 1.27.5 or later.

## Usage

```go
package main

import (
	"fmt"
	"log"

	"github.com/amir-khaled1/passhash"
)

func main() {
	// When the user signs up: hash the password and store the result.
	hash, err := passhash.Hash("secret123")
	if err != nil {
		log.Fatal(err)
	}

	// When the user logs in: check the password against the stored hash.
	ok, err := passhash.Verify("secret123", hash)
	if err != nil {
		log.Fatal(err) // the stored hash is malformed
	}
	if !ok {
		fmt.Println("wrong password")
		return
	}
	fmt.Println("welcome")
}
```

`Verify` returns:

| Situation | Result |
|---|---|
| Correct password | `true, nil` |
| Wrong password | `false, nil` |
| Malformed or unsupported hash | `false, error` |

## Hash format

```
$argon2id$v=19$m=19456,t=2,p=1$<salt>$<key>
```

| Part | Meaning | Value |
|---|---|---|
| `v` | argon2 version | 19 |
| `m` | memory | 19456 KiB (19 MiB) |
| `t` | iterations | 2 |
| `p` | parallelism | 1 |
| `salt` | random salt, unpadded base64 | 16 bytes |
| `key` | derived key, unpadded base64 | 32 bytes |

Every hash is 97 characters long.

## Limitations

The argon2id parameters are fixed. `Verify` rejects argon2id hashes created with
different parameters, including those from other libraries.

## Tests

```bash
go test ./...
```
