package model

import (
	"bytes"
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xdb"
)

// Column length limits of the CA tables
const (
	// MaxLenForLabel is the length of issuer and profile labels, and of the
	// key identifiers and serial numbers
	MaxLenForLabel = 64
	// MaxLenForName is the length of subject and issuer names, and of the
	// certificate label, locations and revocation text
	MaxLenForName = 260
	// MaxLenForSha256 is the length of a hex encoded SHA-256 thumbprint
	MaxLenForSha256 = 64
)

// validateTenancy checks the tenancy of a CA row: every row has an org; a
// zero project is the org scope.
func validateTenancy(orgID xdb.ID) error {
	if orgID.IsZero() {
		return errors.New("invalid org ID: required")
	}
	return nil
}

// notTextFmt is the refusal of a value with what PostgreSQL does not store
// as text; its argument is the name of the column
const notTextFmt = "invalid %s: a NUL character or bytes that are not UTF-8"

// validateText checks that a column value is text the database holds:
// PostgreSQL stores no NUL character and no bytes that are not UTF-8, and
// refuses the row of a value that has one. The value is not in the error:
// it may not print.
func validateText(name, val string) error {
	if !utf8.ValidString(val) || strings.ContainsRune(val, 0) {
		return errors.Errorf(notTextFmt, name)
	}
	return nil
}

// CutText returns the text cut to maxBytes bytes at most, on a character:
// a cut that divides a character leaves bytes that are not UTF-8, which
// PostgreSQL refuses in a row (validateText), so the bytes of the divided
// character are left out too. A text that fits is returned as it is. It is
// for the text the service writes itself and shortens to its column, as the
// title of an event or the failure of a ceremony.
func CutText(val string, maxBytes int) string {
	if len(val) <= maxBytes {
		return val
	}
	cut := max(maxBytes, 0)
	for cut > 0 && !utf8.RuneStart(val[cut]) {
		cut--
	}
	return val[:cut]
}

// validateMetadata checks that the names and the values of a flat map that
// a jsonb column stores are text the database holds (validateText): a NUL
// character in one is refused by the insert, and bytes that are not UTF-8
// are replaced with U+FFFD when the map is encoded, so the row would not
// have the value it was given
func validateMetadata(name string, md xdb.Metadata) error {
	for k, v := range md {
		err := validateText(name, k)
		if err != nil {
			return err
		}
		err = validateText(name, v)
		if err != nil {
			return err
		}
	}
	return nil
}

// validateDocument checks that the value of a jsonb column is a document the
// database holds: JSON in UTF-8, without a NUL character in a name or in a
// string, which PostgreSQL does not store however JSON escapes it, and
// without an escape of half a surrogate pair, which is no character. The
// bytes are checked before the decoder reads them, since it replaces what is
// not UTF-8 and half a pair with U+FFFD; a number is not converted, so one
// that no float64 holds does not end the check. A number beyond the range of
// the numeric type of PostgreSQL is not looked for.
func validateDocument(name string, doc JSON) error {
	if doc.IsEmpty() {
		return nil
	}
	if !utf8.Valid(doc) {
		return errors.Errorf(notTextFmt, name)
	}
	if !json.Valid(doc) {
		return errors.Errorf("invalid %s: not a JSON document", name)
	}
	if halfSurrogate(doc) {
		return errors.Errorf("invalid %s: an escape of half a surrogate pair", name)
	}
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			// the end of the document
			return nil
		}
		if err != nil {
			return errors.Wrapf(err, "invalid %s", name)
		}
		// a name of an object is a string token too
		if text, ok := tok.(string); ok {
			err = validateText(name, text)
			if err != nil {
				return err
			}
		}
	}
}

const (
	// unicodeEscapeLen is the length of the escape of a UTF-16 unit in
	// JSON: a backslash, u and the digits
	unicodeEscapeLen = 6
	// unicodeEscapeDigits is the offset of the digits in that escape
	unicodeEscapeDigits = 2
)

// halfSurrogate reports whether a valid JSON document has an escape of a
// UTF-16 surrogate that is not one of a pair: a high one without a low one
// after it, or a low one alone. A backslash is in a string there, and
// escapes the byte after it.
func halfSurrogate(doc []byte) bool {
	for i := 0; i < len(doc); i++ {
		if doc[i] != '\\' {
			continue
		}
		high, ok := escapedUnit(doc[i:])
		if !ok {
			// the escape of one character, which is skipped with it
			i++
			continue
		}
		i += unicodeEscapeLen - 1
		if !utf16.IsSurrogate(high) {
			continue
		}
		low, ok := escapedUnit(doc[i+1:])
		if !ok || utf16.DecodeRune(high, low) == utf8.RuneError {
			return true
		}
		i += unicodeEscapeLen
	}
	return false
}

// escapedUnit returns the UTF-16 unit of the escape that the bytes start
// with, when they start with one
func escapedUnit(b []byte) (rune, bool) {
	if len(b) < unicodeEscapeLen || b[0] != '\\' || b[1] != 'u' {
		return 0, false
	}
	unit, err := strconv.ParseUint(string(b[unicodeEscapeDigits:unicodeEscapeLen]), 16, 16)
	if err != nil {
		return 0, false
	}
	return rune(unit), true
}

// validateChars checks that a column value is text the database holds
// (validateText) and fits the limit of its column, which PostgreSQL counts
// in characters. validateLength counts bytes, which is stricter: this one
// refuses no value that the column stores.
func validateChars(name, val string, maxChars int) error {
	err := validateText(name, val)
	if err != nil {
		return err
	}
	if n := utf8.RuneCountInString(val); n > maxChars {
		return errors.Errorf("invalid %s length: %d", name, n)
	}
	return nil
}

// validateLength checks that a column value is there when it is required,
// fits its length limit and is text the database holds (validateText)
func validateLength(name, val string, maxLen int, required bool) error {
	if required && val == "" {
		return errors.Errorf("invalid %s: required", name)
	}
	if len(val) > maxLen {
		return errors.Errorf("invalid %s length: %d", name, len(val))
	}
	return validateText(name, val)
}
