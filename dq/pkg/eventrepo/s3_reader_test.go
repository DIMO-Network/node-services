package eventrepo

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/stretchr/testify/require"
)

// bodyGetter serves one object and records whether its body was read.
type bodyGetter struct {
	data          []byte
	contentLength bool
	read          bool
}

func (g *bodyGetter) GetObject(context.Context, *s3.GetObjectInput, ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	r := bytes.NewReader(g.data)
	out := &s3.GetObjectOutput{Body: io.NopCloser(readerFunc(func(p []byte) (int, error) {
		g.read = true
		return r.Read(p)
	}))}
	if g.contentLength {
		n := int64(len(g.data))
		out.ContentLength = &n
	}
	return out, nil
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// With a Content-Length, reserve sees the size before any body byte is
// read, and its error aborts the download unwrapped.
func TestDownloadObjectReserving_BeforeRead(t *testing.T) {
	over := errors.New("over budget")
	g := &bodyGetter{data: []byte("payload"), contentLength: true}
	var got int64
	_, err := DownloadObjectReserving(context.Background(), g, "b", "k", func(n int64) error {
		got = n
		return over
	})
	require.Equal(t, over, err)
	require.Equal(t, int64(7), got)
	require.False(t, g.read, "no body byte read once the reservation failed")

	data, err := DownloadObjectReserving(context.Background(), g, "b", "k", func(int64) error { return nil })
	require.NoError(t, err)
	require.Equal(t, "payload", string(data))
}

// Without a Content-Length the size is known only after reading.
func TestDownloadObjectReserving_NoContentLength(t *testing.T) {
	over := errors.New("over budget")
	g := &bodyGetter{data: []byte("payload")}
	var got int64
	_, err := DownloadObjectReserving(context.Background(), g, "b", "k", func(n int64) error {
		got = n
		return over
	})
	require.Equal(t, over, err)
	require.Equal(t, int64(7), got)
}
