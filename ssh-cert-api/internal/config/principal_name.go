package config

import (
	"fmt"
	"unicode"
	"unicode/utf8"
)

// ValidatePrincipalName reports whether s is acceptable as a principal, group
// or member name. It is the single predicate behind config load, the /sign
// request check and the authenticated-username check, so the same string is
// judged identically wherever it enters the system.
//
// A name must be non-empty, valid UTF-8, and free of whitespace, control
// and invisible formatting characters, ',' and '#'. Each exclusion has a concrete consumer downstream:
//   - ',' separates principals when a certificate is issued with ssh-keygen -n
//     and fields in a Casbin policy line, so a name containing one is read back
//     as two (or collides with another rule);
//   - '#' starts a comment in sshd's AuthorizedPrincipalsFile;
//   - whitespace separates principals in that file, and a padded name is a
//     different string from its trimmed form, which is how a value that
//     validated as "$self" once reached the signer as " $self";
//   - control characters and invalid UTF-8 have no business in an account name
//     and corrupt logs and audit trails;
//   - invisible formatting characters (Unicode Cf: zero-width, bidi overrides)
//     let two different names render identically.
//
// The reserved tokens "*" and "$self" pass this predicate and are handled by
// their own rules. They are compared exactly, never trimmed, so " $self" is
// refused here as whitespace rather than quietly accepted as "$self".
//
// The returned error quotes the offending value with %q, so callers wrap it
// with the group or field it was found in and need not repeat the value.
func ValidatePrincipalName(s string) error {
	if reason := principalNameDefect(s); reason != "" {
		return &PrincipalNameError{Value: s, Reason: reason}
	}
	return nil
}

// PrincipalNameError is the refusal ValidatePrincipalName returns. Reason names
// the defect without repeating the value, so a caller that must not log the
// full value (the auth middleware, where it is attacker-supplied) can log the
// reason alone.
type PrincipalNameError struct {
	Value  string
	Reason string
}

func (e *PrincipalNameError) Error() string {
	return fmt.Sprintf("invalid principal name %q: %s", e.Value, e.Reason)
}

// principalNameDefect returns the first defect found in s, or "" when s is
// acceptable.
func principalNameDefect(s string) string {
	if s == "" {
		return "empty"
	}
	if !utf8.ValidString(s) {
		return "not valid UTF-8"
	}
	for _, r := range s {
		switch {
		case unicode.IsSpace(r):
			return "contains whitespace"
		case unicode.IsControl(r):
			return "contains a control character"
		case unicode.Is(unicode.Cf, r):
			// Zero-width characters, bidi overrides, BOM, soft hyphen: none is
			// whitespace or a control character, yet each makes a name render
			// identically to a different one ("root\u200b" looks like "root").
			return "contains an invisible formatting character"
		case r == utf8.RuneError:
			// The string is valid UTF-8 (checked above), so this is a literal
			// U+FFFD. encoding/json substitutes it for invalid bytes, so it is
			// what malformed input looks like once it has been decoded.
			return "contains the Unicode replacement character (malformed input)"
		case r == ',':
			return "contains ',' (the principal separator)"
		case r == '#':
			return "contains '#' (starts a comment in AuthorizedPrincipalsFile)"
		}
	}
	return ""
}
