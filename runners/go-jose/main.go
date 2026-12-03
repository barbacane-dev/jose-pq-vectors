// Runs the vectors through go-jose (Go 1.27 or later for ML-DSA). A token is
// parsed with the key's alg as the only algorithm allowed, then verified.
package main

import (
	"crypto"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	jose "github.com/go-jose/go-jose/v4"
)

type test struct {
	ID         string          `json:"id"`
	Kind       string          `json:"kind"`
	JWK        json.RawMessage `json:"jwk"`
	JWS        string          `json:"jws"`
	Expected   string          `json:"expected"`
	Level      string          `json:"level"`
	Thumbprint string          `json:"thumbprint"`
}

func verify(t test) error {
	var key jose.JSONWebKey
	if err := json.Unmarshal(t.JWK, &key); err != nil {
		return fmt.Errorf("jwk: %w", err)
	}
	jws, err := jose.ParseSignedCompact(t.JWS, []jose.SignatureAlgorithm{jose.SignatureAlgorithm(key.Algorithm)})
	if err != nil {
		return fmt.Errorf("parse: %w", err)
	}
	if _, err := jws.Verify(&key); err != nil {
		return fmt.Errorf("verify: %w", err)
	}
	return nil
}

func privateKey(t test) error {
	var key jose.JSONWebKey
	if err := json.Unmarshal(t.JWK, &key); err != nil {
		return fmt.Errorf("jwk: %w", err)
	}
	if key.IsPublic() || !key.Valid() {
		return errors.New("not a valid private key")
	}
	return nil
}

func thumbprint(t test) (string, error) {
	var key jose.JSONWebKey
	if err := json.Unmarshal(t.JWK, &key); err != nil {
		return "", fmt.Errorf("jwk: %w", err)
	}
	sum, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(sum), nil
}

func main() {
	pass, fail := 0, 0
	for _, path := range os.Args[1:] {
		raw, err := os.ReadFile(path)
		if err != nil {
			panic(err)
		}
		var file struct{ Tests []test }
		if err := json.Unmarshal(raw, &file); err != nil {
			panic(err)
		}
		for _, t := range file.Tests {
			var ok bool
			var got string
			switch t.Kind {
			case "thumbprint":
				tp, err := thumbprint(t)
				ok, got = err == nil && tp == t.Thumbprint, tp
				if err != nil {
					got = err.Error()
				}
			default:
				check := verify
				if t.Kind == "private-key" {
					check = privateKey
				}
				err := check(t)
				ok = (err == nil) == (t.Expected == "valid")
				got = "valid"
				if err != nil {
					got = err.Error()
				}
			}
			mark := "ok  "
			if ok {
				pass++
			} else {
				fail++
				mark = "FAIL"
			}
			label := t.Expected
			if label == "" {
				label = "match"
			}
			if t.Level != "" {
				label += ", " + t.Level
			}
			if len(got) > 110 {
				got = got[:110]
			}
			fmt.Printf("%s %s [%s]: %s\n", mark, t.ID, label, got)
		}
	}
	fmt.Printf("%d as expected, %d not, 0 not supported\n", pass, fail)
}
