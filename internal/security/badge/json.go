package badge

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// maxJSONDepth bounds object and array nesting while scanning. A badge
// payload is flat; anything deeply nested is not one, and the limit keeps a
// hostile document from driving the scan's stack.
const maxJSONDepth = 8

// strictUnmarshal decodes JSON into out, rejecting unknown fields, duplicate
// keys, and trailing content.
//
// DisallowUnknownFields does not cover duplicates: encoding/json accepts
// {"kind":"sidecar","kind":"operator"} and silently keeps the last value. For
// a signed document that is a real hazard — one reader could take the first
// value and another the last, with the same valid signature over both
// readings. Rejecting the document removes the ambiguity instead of picking a
// winner.
func strictUnmarshal(data []byte, out any) error {
	if err := checkNoDuplicateKeys(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	// Exactly one JSON value: trailing content would be covered by the
	// signature yet ignored by the decoder.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing content after the JSON document")
	}
	return nil
}

// checkNoDuplicateKeys walks the whole document and fails on any object that
// names the same key twice.
func checkNoDuplicateKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := scanValue(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing content after the JSON document")
	}
	return nil
}

// scanValue consumes exactly one JSON value, descending through objects and
// arrays. Each object gets its own key set, so a key repeated across sibling
// objects is fine and one repeated within a single object is not.
func scanValue(dec *json.Decoder, depth int) error {
	if depth > maxJSONDepth {
		return fmt.Errorf("JSON nesting deeper than %d levels", maxJSONDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil // a scalar; nothing to descend into
	}

	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return errors.New("malformed JSON object key")
			}
			if _, dup := seen[key]; dup {
				return fmt.Errorf("duplicate JSON field %q", key)
			}
			seen[key] = struct{}{}
			if err := scanValue(dec, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := scanValue(dec, depth+1); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("unexpected JSON delimiter %q", delim)
	}

	// Consume the matching closing delimiter.
	_, err = dec.Token()
	return err
}
