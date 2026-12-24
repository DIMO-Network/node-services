// Package strictjson decodes JSON whose every field must be understood.
//
// encoding/json drops a key it does not know, matches keys to fields whatever
// their case, and keeps the last of two equal keys. So a misspelled field of a
// signed document would vanish without a word, and two readers could disagree
// about what was signed. DisallowUnknownFields catches only the first of the
// three.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
)

// ErrUnknownField means an object holds a key that is not a field of the
// struct it is decoded into, spelled exactly, or holds a key twice.
var ErrUnknownField = errors.New("unknown, wrong-case or duplicate field")

// Decode unmarshals data into v, a pointer, as encoding/json does, but first
// checks every object key in data. A key where v has a struct must be one of
// the struct's JSON names, case included, and no object, at any depth, may hold
// a key twice, whether it stands for a struct or a map. Either is
// ErrUnknownField, and v is left alone. Anything after the value is refused as
// well.
//
// Where v has no struct or map to compare with, as under a json.RawMessage or
// an any, only duplicate keys are refused. The fields of an embedded struct are
// not recognized, so their keys are refused.
func Decode(data []byte, v any) error {
	// Checks the whole input's syntax: trailing data and nesting past
	// encoding/json's limit end here, so the walk below cannot recurse deep.
	var raw json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := checkValue(dec, reflect.TypeOf(v)); err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

// checkValue reads one value from dec and checks the keys in it against t, the
// type it is decoded into, or nil when only duplicates can be checked.
func checkValue(dec *json.Decoder, t reflect.Type) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil // A string, a number, a boolean or null holds no keys.
	}
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if delim == '[' {
		var elem reflect.Type
		if t != nil && (t.Kind() == reflect.Slice || t.Kind() == reflect.Array) {
			elem = t.Elem()
		}
		for dec.More() {
			if err := checkValue(dec, elem); err != nil {
				return err
			}
		}
	} else if err := checkObject(dec, t); err != nil {
		return err
	}
	_, err = dec.Token() // The closing delimiter.
	return err
}

// checkObject checks the keys and values of the object dec has just entered.
func checkObject(dec *json.Decoder, t reflect.Type) error {
	var fields map[string]reflect.Type
	var elem reflect.Type
	if t != nil {
		switch t.Kind() {
		case reflect.Struct:
			fields = fieldTypes(t)
		case reflect.Map:
			elem = t.Elem()
		}
	}
	seen := map[string]struct{}{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := tok.(string)
		if !ok {
			return fmt.Errorf("object key is not a string: %v", tok)
		}
		if _, dup := seen[key]; dup {
			return fmt.Errorf("%w: %s appears twice", ErrUnknownField, Quote(key))
		}
		seen[key] = struct{}{}
		next := elem
		if fields != nil {
			if next, ok = fields[key]; !ok {
				return fmt.Errorf("%w: %s", ErrUnknownField, Quote(key))
			}
		}
		if err := checkValue(dec, next); err != nil {
			return err
		}
	}
	return nil
}

// fieldTypes maps the JSON name of each field of struct t to its type.
func fieldTypes(t reflect.Type) map[string]reflect.Type {
	fields := make(map[string]reflect.Type, t.NumField())
	for i := range t.NumField() {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if !f.IsExported() || f.Anonymous || tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if name == "" {
			name = f.Name
		}
		fields[name] = f.Type
	}
	return fields
}

// Quote returns s, a key or an id of the caller's choosing, as an error shows
// it. It can be long, and the error is sent back and logged, so it is cut.
func Quote(s string) string {
	const most = 64
	if len(s) > most {
		return fmt.Sprintf("%q...", s[:most])
	}
	return fmt.Sprintf("%q", s)
}
