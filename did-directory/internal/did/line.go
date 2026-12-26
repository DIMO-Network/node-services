package did

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/DIMO-Network/node-services/did-directory/internal/strictjson"
)

// OpLine is an operation's record as the registry and a mirror serve it: a line
// of GET /export, and an item of GET /:did/log/audit. The order of the fields is
// part of the format.
type OpLine struct {
	Seq       int64     `json:"seq"`
	DID       string    `json:"did"`
	CID       string    `json:"cid"`
	Operation Operation `json:"operation"`
	CreatedAt string    `json:"createdAt"` // see CreatedAtLayout
	PQSunset  *string   `json:"pqSunset"`  // the sunset in force at seq, null for none
	Receipt   string    `json:"receipt"`
}

// EntryLine is a registry entry's record: a line of GET /export, and an item of
// GET /registry/entries. Its receipt covers the line marshalled without the
// receipt (EntryReceiptMessage), so the order of the fields is part of the
// format here too.
type EntryLine struct {
	Seq       int64         `json:"seq"`
	Entry     RegistryEntry `json:"entry"`
	Sigs      []RootSig     `json:"sigs"`
	CreatedAt string        `json:"createdAt"` // see CreatedAtLayout
	Receipt   string        `json:"receipt,omitempty"`
}

// Line is a record of the log. Exactly one of the two is set.
type Line struct {
	Op    *OpLine
	Entry *EntryLine
}

// Seq is the record's place in the log.
func (l Line) Seq() int64 {
	switch {
	case l.Op != nil:
		return l.Op.Seq
	case l.Entry != nil:
		return l.Entry.Seq
	default:
		return 0
	}
}

// CreatedAt is the record's time, as the line has it.
func (l Line) CreatedAt() string {
	switch {
	case l.Op != nil:
		return l.Op.CreatedAt
	case l.Entry != nil:
		return l.Entry.CreatedAt
	default:
		return ""
	}
}

// MarshalJSON writes the record that is set, as itself.
func (l Line) MarshalJSON() ([]byte, error) {
	switch {
	case l.Op != nil && l.Entry == nil:
		return json.Marshal(l.Op)
	case l.Entry != nil && l.Op == nil:
		return json.Marshal(l.Entry)
	default:
		return nil, errors.New("a line is an operation's or an entry's")
	}
}

// DecodeLine decodes one line of GET /export. A line with the key "entry" is a
// registry entry's, any other must be an operation's.
//
// A key that is unknown, in the wrong case or repeated is ErrUnknownField, at
// any depth, and the operation inside goes through DecodeOperation. White space
// apart, a line must be the very text that json.Marshal gives for it, or it is
// ErrNonCanonical: fields in order, none left out, no null for a number. The
// receipt of an entry covers that text, and a reader that hashes the bytes it
// was sent must come to the same answer. Only the receipt may be missing: it is
// then the receipt's check that refuses the line, as ErrReceipt.
//
// What the line says is not checked: not even its createdAt.
func DecodeLine(data []byte) (Line, error) {
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(data, &keys); err != nil {
		return Line{}, err
	}
	if _, ok := keys["entry"]; ok {
		l, err := decodeEntryLine(data)
		if err != nil {
			return Line{}, err
		}
		return Line{Entry: &l}, nil
	}
	l, err := decodeOpLine(data)
	if err != nil {
		return Line{}, err
	}
	return Line{Op: &l}, nil
}

// DecodeOpLines decodes a DID's audit log, a JSON array of operation lines,
// each as DecodeLine does.
func DecodeOpLines(data []byte) ([]OpLine, error) { return decodeLines(data, decodeOpLine) }

// DecodeEntryLines decodes a registry's entries, a JSON array of entry lines,
// each as DecodeLine does.
func DecodeEntryLines(data []byte) ([]EntryLine, error) { return decodeLines(data, decodeEntryLine) }

func decodeLines[T any](data []byte, decode func([]byte) (T, error)) ([]T, error) {
	if err := requireArray(data); err != nil {
		return nil, err
	}
	var items []json.RawMessage
	if err := json.Unmarshal(data, &items); err != nil {
		return nil, err
	}
	lines := make([]T, len(items))
	for i, item := range items {
		var err error
		if lines[i], err = decode(item); err != nil {
			return nil, fmt.Errorf("line [%d]: %w", i, err)
		}
	}
	return lines, nil
}

func decodeOpLine(data []byte) (OpLine, error) {
	// An OpLine, but for the operation, which DecodeOperation has to see, and a
	// receipt that shows whether it was there.
	var l struct {
		Seq       int64           `json:"seq"`
		DID       string          `json:"did"`
		CID       string          `json:"cid"`
		Operation json.RawMessage `json:"operation"`
		CreatedAt string          `json:"createdAt"`
		PQSunset  *string         `json:"pqSunset"`
		Receipt   *string         `json:"receipt,omitempty"`
	}
	if err := strictjson.Decode(data, &l); err != nil {
		return OpLine{}, err
	}
	op, err := DecodeOperation(l.Operation)
	if err != nil {
		return OpLine{}, fmt.Errorf("operation: %w", err)
	}
	if l.Operation, err = json.Marshal(op); err != nil {
		return OpLine{}, err
	}
	if err := checkCanonical(data, &l); err != nil {
		return OpLine{}, err
	}
	line := OpLine{Seq: l.Seq, DID: l.DID, CID: l.CID, Operation: *op, CreatedAt: l.CreatedAt, PQSunset: l.PQSunset}
	if l.Receipt != nil {
		line.Receipt = *l.Receipt
	}
	return line, nil
}

func decodeEntryLine(data []byte) (EntryLine, error) {
	var line EntryLine
	if err := strictjson.Decode(data, &line); err != nil {
		return EntryLine{}, err
	}
	if err := checkCanonical(data, &line); err != nil {
		return EntryLine{}, err
	}
	return line, nil
}

// checkCanonical checks that data, which decoded into line, is how line is
// marshalled, but for white space.
func checkCanonical(data []byte, line any) error {
	want, err := json.Marshal(line)
	if err != nil {
		return err
	}
	var got bytes.Buffer
	if err := json.Compact(&got, data); err != nil {
		return err
	}
	if !bytes.Equal(got.Bytes(), want) {
		return fmt.Errorf("%w: the line is not written as the registry writes it", ErrNonCanonical)
	}
	return nil
}
