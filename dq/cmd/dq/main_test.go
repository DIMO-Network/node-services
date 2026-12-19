package main

import (
	"bytes"
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/types/known/emptypb"
)

func TestRunGRPC_BoundedStop(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	srv := grpc.NewServer(grpc.UnknownServiceHandler(func(_ any, stream grpc.ServerStream) error {
		close(started)
		<-stream.Context().Done()
		return stream.Context().Err()
	}))

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	var logBuf syncBuffer
	go func() { done <- runGRPC(ctx, srv, lis, 200*time.Millisecond, zerolog.New(&logBuf)) }()

	cc, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cc.Close() }()
	cctx, ccancel := context.WithTimeout(context.Background(), time.Hour)
	defer ccancel()
	go func() {
		_ = cc.Invoke(cctx, "/x.Y/Z", &emptypb.Empty{}, &emptypb.Empty{})
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("handler never started")
	}

	begin := time.Now()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(1200 * time.Millisecond):
		t.Fatal("runGRPC did not return within stopTimeout+1s")
	}
	if time.Since(begin) < 150*time.Millisecond {
		t.Fatalf("returned too fast, GracefulStop not attempted: %v", time.Since(begin))
	}
	// The forced stop is logged on the real logger, not a context logger
	// nothing installed.
	if !strings.Contains(logBuf.String(), "forcing stop") {
		t.Fatalf("forced stop not logged: %q", logBuf.String())
	}
}

// syncBuffer is a bytes.Buffer safe for the logger's goroutine and the test.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
