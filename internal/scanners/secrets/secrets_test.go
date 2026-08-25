package secrets

import (
	"testing"
)

func TestSecretPatterns_AWS(t *testing.T) {
	testCases := []struct {
		name    string
		input   string
		pattern string
		match   bool
	}{
		{"Valid AWS Key", "AKIAIOSFODNN7EXAMPLE", "AWS_ACCESS_KEY", true},
		{"Valid AWS ASIA Key", "ASIAIAAAMMMLLLKKK111", "AWS_ACCESS_KEY", true},
		{"Invalid AWS Key", "NOT_AN_AWS_KEY_AT_ALL", "AWS_ACCESS_KEY", false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			regex := secretPatterns[tc.pattern]
			if regex == nil {
				t.Fatalf("pattern %s not found", tc.pattern)
			}
			found := regex.MatchString(tc.input)
			if found != tc.match {
				t.Errorf("pattern %s on input %q: got %v, want %v", tc.pattern, tc.input, found, tc.match)
			}
		})
	}
}

func TestSecretPatterns_JWT(t *testing.T) {
	fakeJWT := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	regex := secretPatterns["Potential_JWT"]
	if !regex.MatchString(fakeJWT) {
		t.Error("expected JWT pattern to match a valid JWT-like string")
	}

	notJWT := "this.is.not.a.jwt"
	if regex.MatchString(notJWT) {
		t.Error("expected JWT pattern NOT to match a non-JWT string")
	}
}

func TestSecretPatterns_GitHubToken(t *testing.T) {
	validToken := "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"
	regex := secretPatterns["GITHUB_TOKEN"]
	if regex == nil {
		t.Fatal("GITHUB_TOKEN pattern not found")
	}
	if !regex.MatchString(validToken) {
		t.Error("expected GITHUB_TOKEN pattern to match a valid GitHub PAT")
	}

	invalidToken := "ghx_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"
	if regex.MatchString(invalidToken) {
		t.Error("expected GITHUB_TOKEN pattern NOT to match an invalid prefix")
	}
}

func TestSecretPatterns_PrivateKey(t *testing.T) {
	rsaKey := "-----BEGIN RSA PRIVATE KEY-----"
	ecKey := "-----BEGIN EC PRIVATE KEY-----"
	genericKey := "-----BEGIN PRIVATE KEY-----"

	regex := secretPatterns["PRIVATE_KEY"]
	if regex == nil {
		t.Fatal("PRIVATE_KEY pattern not found")
	}

	for _, key := range []string{rsaKey, ecKey, genericKey} {
		if !regex.MatchString(key) {
			t.Errorf("expected PRIVATE_KEY pattern to match: %s", key)
		}
	}
}

func TestSecretPatterns_BearerToken(t *testing.T) {
	validBearer := "Bearer eyJhbGciOiJIUzI1NiJ9"
	regex := secretPatterns["Generic_Bearer_Token"]
	if regex == nil {
		t.Fatal("Generic_Bearer_Token pattern not found")
	}
	if !regex.MatchString(validBearer) {
		t.Error("expected Bearer pattern to match a valid Bearer token")
	}
}
