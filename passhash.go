// Package passhash hashes and verifies passwords using argon2id.
//
// Hash generates a random salt for each password and returns a single string
// containing the algorithm, its parameters, the salt and the key. Store that
// string and pass it to Verify to check a password later.
package passhash

import (
	"crypto/rand"

	"golang.org/x/crypto/argon2"

	"encoding/base64"

	"fmt"

	"strings"

	"errors"

	"regexp"

	"crypto/subtle"
)

// argon2id parameters used by Hash and required by Verify.
const (
	saltLen    = 16 // bytes
	keyLen     = 32 // bytes
	iterations = 2
	memory     = 19 * 1024 // KiB (19 MiB)
	threads    = 1
)

var hashFormat = regexp.MustCompile(`^\$argon2id\$v=19\$m=19456,t=2,p=1\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$`)

// ErrWrongHashFormat is returned by Verify when the hash is malformed or was
// created with parameters other than the ones used by this package. Use
// errors.Is to check for it.
var ErrWrongHashFormat = errors.New("passhash: hash has the wrong format")

// Hash returns the argon2id hash of password, ready to be stored. The result
// has the form:
//
//	$argon2id$v=19$m=19456,t=2,p=1$<salt>$<key>
//
// where salt and key are base64 encoded without padding. The salt is random,
// so hashing the same password twice gives different results.
//
// The returned error is currently always nil.
func Hash(password string) (string, error) {

	// create salt
	salt := make([]byte, saltLen)
	// generate a random salt
	rand.Read(salt)
	//create the key
	key := argon2.IDKey([]byte(password), salt, iterations, memory, threads, keyLen)
	// encode the salt and the key into readable characters
	encodedSalt := base64.RawStdEncoding.EncodeToString(salt)
	encodedKey := base64.RawStdEncoding.EncodeToString(key)
	passwordToStore := fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, memory, iterations, threads, encodedSalt, encodedKey)
	return passwordToStore, nil

}

// Verify reports whether password matches hash, which must be a string
// returned by Hash.
//
// A wrong password is not an error: Verify returns false and a nil error. The
// error is non-nil only if hash is malformed or was created with parameters
// other than the ones used by this package.
func Verify(password, hash string) (bool, error) {

	if !hashFormat.MatchString(hash) {
		return false, ErrWrongHashFormat
	}
	parts := strings.Split(hash, "$")
	encodedSalt := parts[len(parts)-2]
	encodedKey := parts[len(parts)-1]
	salt, err := base64.RawStdEncoding.DecodeString(encodedSalt)
	if err != nil {
		return false, err
	}
	genKey := argon2.IDKey([]byte(password), salt, iterations, memory, threads, keyLen)
	key, err := base64.RawStdEncoding.DecodeString(encodedKey)
	if err != nil {
		return false, err
	}
	result := subtle.ConstantTimeCompare(key, genKey)
	return result == 1, nil
}
