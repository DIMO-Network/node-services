package documents_test

import (
	"errors"
	"testing"

	"github.com/DIMO-Network/node-services/din/internal/convert"
	"github.com/DIMO-Network/node-services/din/internal/documents"
	dt "github.com/DIMO-Network/node-services/din/internal/documents/documentstest"
)

// FuzzCheck drives Check with arbitrary /v2/documents bodies against a valid
// token. It must never panic, and every refusal must wrap convert.ErrValidation
// or documents.ErrForbidden, the two the handler turns into 4xx.
func FuzzCheck(f *testing.F) {
	valid := event()
	f.Add(body(f, valid))
	f.Add([]byte(`{}`))
	f.Add([]byte(``))
	f.Add([]byte(`null`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`{"subject":"` + dt.Car + `"}`))
	f.Add([]byte(`{"subject":"` + dt.Car + `","type":"dimo.document.thing.definition","data":null}`))
	f.Add([]byte(`{"subject":"did:dimo:other","type":"dimo.document.x","data_base64":"AAAA"}`))
	f.Add([]byte("\xff\xfe{"))

	tok := token()
	f.Fuzz(func(t *testing.T, in []byte) {
		ev, err := documents.Check(tok, in)
		if err == nil {
			if ev.Producer != tok.Subject || ev.Source != tok.Subject {
				t.Fatalf("source/producer = %q/%q, want the token's subject", ev.Source, ev.Producer)
			}
			return
		}
		if !errors.Is(err, convert.ErrValidation) && !errors.Is(err, documents.ErrForbidden) {
			t.Fatalf("error is neither ErrValidation nor ErrForbidden: %v", err)
		}
	})
}
