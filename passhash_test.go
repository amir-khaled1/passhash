package passhash

import (
	"regexp"
	"testing"
)

func TestHash(t *testing.T) {
	// test if the hash has the right format
	secret := "secret123"
	hashFormat := regexp.MustCompile(`^\$argon2id\$v=19\$m=19456,t=2,p=1\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$`)
	hash, err := Hash(secret)
	if err != nil {
		t.Fatal(err)
	}
	if !hashFormat.MatchString(hash) {
		t.Errorf("hashed password : %q, wrong format", hash)
	}

	// test if the hash is different from the first time

	hash2, err := Hash(secret)
	if hash == hash2 {
		t.Errorf("the same hash for the word %s after 2 calls of hash function", secret)
	}
}

var verifyCases = []struct {
	password string
	hash     string
	want     bool // expected result
	wantErr  bool // true if an error is expected
}{
	// correct password: true, nil
	{"secret123", "$argon2id$v=19$m=19456,t=2,p=1$ztgGhCeKKwEp47FicTTsRw$NtBUyiwHR7+YeHxpRbqHxJIP0Z8lf5tiO3w+qOYsc3U", true, false},                                                                            // normal
	{"", "$argon2id$v=19$m=19456,t=2,p=1$ZSM74HZGYmvtrYq1iKnwOA$EDzTAtffiVEh08RzBgq2Sw/JzQ006LU4J1M/dlPEuoQ", true, false},                                                                                     // empty password
	{"pässwörd🔒", "$argon2id$v=19$m=19456,t=2,p=1$pmiEAp4Mb+bTRyhKGQz/BA$UIfIEFbTLOcXlau9YyL7184JYxBbXfd7BI2yPX5CPsc", true, false},                                                                            // non-ASCII
	{" with spaces ", "$argon2id$v=19$m=19456,t=2,p=1$oxs+Rwb5gR7d6hBOXc4LzQ$OGtdrdcamuvuJ5VbBrzH2iGrcZKC3w04M7u9c/YFv/E", true, false},                                                                        // spaces
	{"this is a very long passphrase that goes well past the 72 byte limit that bcrypt has", "$argon2id$v=19$m=19456,t=2,p=1$LdgpUIunwA73+0xli6CtMw$byYOXzAKQvpo2s7Q8psOxyMtTEBu3jLd6yayLQa0oRw", true, false}, // long

	// wrong password: false, nil
	{"wrong", "$argon2id$v=19$m=19456,t=2,p=1$ztgGhCeKKwEp47FicTTsRw$NtBUyiwHR7+YeHxpRbqHxJIP0Z8lf5tiO3w+qOYsc3U", false, false},      // different password
	{"", "$argon2id$v=19$m=19456,t=2,p=1$ztgGhCeKKwEp47FicTTsRw$NtBUyiwHR7+YeHxpRbqHxJIP0Z8lf5tiO3w+qOYsc3U", false, false},           // empty password
	{"Secret123", "$argon2id$v=19$m=19456,t=2,p=1$ztgGhCeKKwEp47FicTTsRw$NtBUyiwHR7+YeHxpRbqHxJIP0Z8lf5tiO3w+qOYsc3U", false, false},  // different case
	{"secret123 ", "$argon2id$v=19$m=19456,t=2,p=1$ztgGhCeKKwEp47FicTTsRw$NtBUyiwHR7+YeHxpRbqHxJIP0Z8lf5tiO3w+qOYsc3U", false, false}, // trailing space
	{"secret12", "$argon2id$v=19$m=19456,t=2,p=1$ztgGhCeKKwEp47FicTTsRw$NtBUyiwHR7+YeHxpRbqHxJIP0Z8lf5tiO3w+qOYsc3U", false, false},   // missing last character

	// malformed hash: false, error
	{"secret123", "", false, true},          // empty hash
	{"secret123", "secret123", false, true}, // not a hash
	{"secret123", "$argon2id$v=19$m=19456,t=2,p=1$ztgGhCeKKwEp47FicTTsRw$NtBUyiwHR7+YeHxpRbqHxJIP0Z8lf5tiO3w+qOYsc3", false, true},    // truncated key
	{"secret123", "$argon2id$v=19$m=19456,t=2,p=1$ztgGhCeKKwEp47FicTTsRw$NtBUyiwHR7+YeHxpRbqHxJIP0Z8lf5tiO3w+qOYsc3UA", false, true},  // extra character
	{"secret123", "$argon2id$v=19$m=19456,t=2,p=1$ztgGhCeKKwEp47FicTTsRw$NtBUyiwHR7+YeHxpRbqHxJIP0Z8lf5tiO3w+qOYsc3U\n", false, true}, // trailing newline
	{"secret123", "$argon2i$v=19$m=19456,t=2,p=1$ztgGhCeKKwEp47FicTTsRw$NtBUyiwHR7+YeHxpRbqHxJIP0Z8lf5tiO3w+qOYsc3U", false, true},    // wrong algorithm
	{"secret123", "$argon2id$v=16$m=19456,t=2,p=1$ztgGhCeKKwEp47FicTTsRw$NtBUyiwHR7+YeHxpRbqHxJIP0Z8lf5tiO3w+qOYsc3U", false, true},   // wrong version
	{"secret123", "$argon2id$v=19$m=19456,t=3,p=1$ztgGhCeKKwEp47FicTTsRw$NtBUyiwHR7+YeHxpRbqHxJIP0Z8lf5tiO3w+qOYsc3U", false, true},   // different parameters
	{"secret123", "$argon2id$v=19$m=19456,t=2,p=1$NtBUyiwHR7+YeHxpRbqHxJIP0Z8lf5tiO3w+qOYsc3U", false, true},                          // missing salt
	{"secret123", "$argon2id$v=19$m=19456,t=2,p=1$ztgGhCeKKwEp47FicTTsRw$NtBUyiwHR7+YeHxpRbqHxJIP0Z8lf5tiO3w+qOYsc3!", false, true},   // invalid base64 character
}

func TestVerify(t *testing.T) {
	for _, c := range verifyCases {
		//check verify
		result, err := Verify(c.password, c.hash)
		if err != nil && !c.wantErr {
			t.Errorf("hash =%s password =%s , wantErr: false, got: true", c.hash, c.password)
		}
		if err == nil && c.wantErr {
			t.Errorf("hash =%s password =%s , wantErr: true, got: false", c.hash, c.password)
		}
		if c.want != result {
			if c.want {
				t.Errorf("hash =%s password =%s , wanted: true, got: false", c.hash, c.password)
			} else {
				t.Errorf("hash =%s password =%s , wanted: false, got: true", c.hash, c.password)
			}
		} else {
			if c.want {
				t.Logf("hash =%s password =%s , wanted: true, got: true", c.hash, c.password)
			} else {
				t.Logf("hash =%s password =%s , wanted: false, got: false", c.hash, c.password)
			}
		}

	}
}
