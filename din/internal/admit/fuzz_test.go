package admit

import (
	"context"
	"errors"
	"testing"

	"github.com/DIMO-Network/node-services/din/internal/convert"
)

// FuzzAdmit feeds arbitrary request bodies, and an arbitrary claimed source,
// through Admit with in-memory keys and grants: the whole parse, header, time,
// signature and grant path a relay's body takes, without a network. It must
// never panic, and every refusal must be one of the package's sentinels, since
// the handler maps those to status codes and anything else would be a 500.
func FuzzAdmit(f *testing.F) {
	fx := newFixture(f)
	one := fx.signed(fx.event(car)).json()
	other := fx.signed(fx.event("did:dimo:car2")).json()
	unsigned := fx.event(car).json()

	f.Add([]byte(one), relay)
	f.Add([]byte("["+one+","+one+"]"), relay)
	f.Add([]byte("["+one+","+other+"]"), relay)
	f.Add([]byte(unsigned), relay)
	f.Add([]byte(one), "did:dimo:someoneelse")
	f.Add([]byte(`[]`), relay)
	f.Add([]byte(`null`), relay)
	f.Add([]byte(`{}`), relay)
	f.Add([]byte(` `), relay)
	f.Add([]byte(`{"specversion":"1.0","id":"a","source":"did:dimo:flespi","data_base64":"!!!"}`), relay)
	f.Add([]byte(`[[[[[[[[[[]]]]]]]]]]`), relay)

	sentinels := []error{
		convert.ErrValidation, ErrForbidden, ErrUnavailable, ErrTooManyEvents, ErrRateLimited,
	}
	f.Fuzz(func(t *testing.T, body []byte, source string) {
		events, err := fx.admit.Admit(context.Background(), source, body)
		if err == nil {
			if len(events) == 0 {
				t.Fatal("admitted a request with no events")
			}
			return
		}
		for _, s := range sentinels {
			if errors.Is(err, s) {
				return
			}
		}
		t.Fatalf("error is not one of the package sentinels: %v", err)
	})
}
