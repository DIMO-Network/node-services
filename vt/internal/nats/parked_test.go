package nats

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// One vehicle's failing messages take a bounded share of the consumer's
// pending ones, and another vehicle's are not counted with them.
func TestParkedMessages_BoundedPerVehicle(t *testing.T) {
	p := &parkedMessages{}
	now := time.Now()
	const delay = 30 * time.Second
	for range maxParkedPerVehicle {
		assert.True(t, p.park("did:dimo:bad", now, delay))
	}
	assert.False(t, p.park("did:dimo:bad", now.Add(delay-1), delay))
	assert.True(t, p.park("did:dimo:other", now, delay))

	later := now.Add(delay)
	assert.True(t, p.park("did:dimo:bad", later, delay), "room again once they have been redelivered")
	assert.Len(t, p.until["did:dimo:bad"], 1)
	p.park("did:dimo:third", later.Add(2*delay), delay)
	assert.Len(t, p.until, 1, "vehicles with nothing waiting are forgotten")
	assert.Less(t, maxParkedPerVehicle*10, 5000, "ten such vehicles leave most of the default MaxAckPending")
}
