package app

import (
	"github.com/vektah/gqlparser/v2/validator/core"
	"github.com/vektah/gqlparser/v2/validator/rules"
)

// maxQueryTokens is the parser token limit on every GraphQL entry point. The
// largest legitimate query (the MCP time series template at 100 entries) is
// about 1,155 tokens; 3,000 bounds validation to a fraction of a second.
const maxQueryTokens = 3000

// maxValidationErrors caps the validation errors one query reports. gqlparser
// reports every error, and a small body of aliased fields makes quadratically
// many, so without a cap one request builds a response of hundreds of MB.
const maxValidationErrors = 20

// cappedValidationRules is the default rule set with every rule's error
// reporting sharing one counter: the first maxValidationErrors errors are
// kept, one summary error follows, and the rest are dropped before their
// messages are formatted. gqlgen calls it once per uncached parse and gqlparser
// runs the rules on one goroutine, so the plain counter is safe.
func cappedValidationRules() *rules.Rules {
	n := 0
	capped := rules.NewRules()
	for name, fn := range rules.NewDefaultRules().GetInner() {
		capped.AddRule(name, func(ev *core.Events, add core.AddErrFunc) {
			fn(ev, func(opts ...core.ErrorOption) {
				n++
				switch {
				case n <= maxValidationErrors:
					add(opts...)
				case n == maxValidationErrors+1:
					add(core.Message("too many validation errors; only the first %d are reported", maxValidationErrors))
				}
			})
		})
	}
	return capped
}
