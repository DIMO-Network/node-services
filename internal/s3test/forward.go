package s3test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

// Forward sends the request on to the S3 server at endpoint, signed with the root
// credentials in place of what it came with.
func Forward(w http.ResponseWriter, r *http.Request, endpoint string) {
	fail := func(err error) { http.Error(w, err.Error(), http.StatusBadGateway) }
	body, err := io.ReadAll(r.Body)
	if err != nil {
		fail(err)
		return
	}
	target, err := url.Parse(endpoint)
	if err != nil {
		fail(err)
		return
	}
	target.Path, target.RawPath, target.RawQuery = r.URL.Path, r.URL.RawPath, r.URL.RawQuery
	if q := r.URL.Query(); q.Has("X-Amz-Signature") {
		for _, k := range []string{"Algorithm", "Credential", "Date", "Expires", "SignedHeaders", "Signature", "Security-Token"} {
			q.Del("X-Amz-" + k)
		}
		target.RawQuery = q.Encode()
	}
	out, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), bytes.NewReader(body))
	if err != nil {
		fail(err)
		return
	}
	for k, vs := range r.Header {
		if strings.HasPrefix(k, "X-Amz-Server-Side-Encryption") {
			continue // versitygw has no keys to encrypt with, and refuses
		}
		switch http.CanonicalHeaderKey(k) {
		case "Authorization", "Host", "Content-Length", "Connection", "Accept-Encoding", "X-Amz-Security-Token":
			continue
		}
		for _, v := range vs {
			out.Header.Add(k, v)
		}
	}
	out.ContentLength = int64(len(body))
	sum := sha256.Sum256(body)
	hash := hex.EncodeToString(sum[:])
	out.Header.Set("X-Amz-Content-Sha256", hash)
	creds := aws.Credentials{AccessKeyID: KeyID, SecretAccessKey: Secret}
	if err := v4.NewSigner(func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true }).SignHTTP(r.Context(), creds, out, hash, "s3", Region, time.Now()); err != nil {
		fail(err)
		return
	}
	resp, err := http.DefaultClient.Do(out)
	if err != nil {
		fail(err)
		return
	}
	defer resp.Body.Close() //nolint:errcheck
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}
