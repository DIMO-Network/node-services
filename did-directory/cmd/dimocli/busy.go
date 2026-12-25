package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
)

const (
	// maxTries is how often a request is sent to a service that is busy.
	maxTries = 5
	// maxWait is the longest wait before the next try. A service that asks for more
	// won't take the request in the time that somebody watches a terminal.
	maxWait = time.Minute
	// longWait is a wait that the person hears of.
	longWait = 5 * time.Second
)

// retryWait sleeps d or until ctx ends; tests replace it.
var retryWait = func(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// waitBusy is how dimocli waits for any service. After the answer to the try-th sending
// of a request it says whether to send it again, and has waited then. That is after a
// 429 or a 503, for as long as its Retry-After says, and longer each time.
func waitBusy(ctx context.Context, service string, try, status int, header http.Header) (bool, error) {
	if status != http.StatusTooManyRequests && status != http.StatusServiceUnavailable || try >= maxTries {
		return false, nil
	}
	seconds, _ := strconv.ParseUint(header.Get("Retry-After"), 10, 16)
	wait := time.Duration(seconds) * time.Second
	if wait > maxWait {
		return false, nil
	}
	wait = max(wait, time.Second<<(try-1))
	if wait >= longWait {
		fmt.Fprintf(os.Stderr, "%s is busy, trying again in %s\n", service, wait)
	}
	return true, retryWait(ctx, wait)
}

// newDirectory is the client of the directory at server that every command uses.
func newDirectory(server string) *client.Client {
	c := client.New(server)
	c.SetVerbose(isVerbose())
	c.WaitWhenBusy(func(ctx context.Context, try, status int, header http.Header) (bool, error) {
		return waitBusy(ctx, server, try, status, header)
	})
	return c
}
