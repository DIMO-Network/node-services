package app

import (
	"context"
	"testing"
	"time"

	"google.golang.org/grpc"
)

func TestUnaryDeadlineInterceptor_ClampsClientDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	var got time.Duration
	_, err := unaryDeadlineInterceptor(30*time.Second)(ctx, nil, &grpc.UnaryServerInfo{}, func(ctx context.Context, _ any) (any, error) {
		dl, ok := ctx.Deadline()
		if !ok {
			t.Fatal("no deadline")
		}
		got = time.Until(dl)
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got > 30*time.Second {
		t.Fatalf("deadline not clamped: %v", got)
	}
}
