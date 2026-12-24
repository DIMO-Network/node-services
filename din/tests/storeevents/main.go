// Command storeevents stores the CloudEvents on its standard input the way din
// does: a payload over DOCUMENT_SIZE_THRESHOLD in BLOB_BUCKET, the event in the
// lake. It is configured by din's environment. dq's tests run it, since they can't
// import din's packages.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/node-services/din/internal/config"
	"github.com/DIMO-Network/node-services/din/internal/lake"
	"github.com/DIMO-Network/node-services/din/internal/s3client"
	"github.com/DIMO-Network/node-services/din/internal/split"
)

func main() {
	if err := run(context.Background(), os.Stdin); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, in io.Reader) error {
	s, err := config.Load()
	if err != nil {
		return err
	}
	blobs, err := s3client.New(ctx, s3client.Config{Bucket: s.BlobBucket, Region: s.S3Region, Endpoint: s.S3Endpoint,
		AccessKeyID: s.S3AccessKeyID, SecretAccessKey: s.S3SecretAccessKey, KMSKeyID: s.S3KMSKeyID})
	if err != nil {
		return err
	}
	splitter := split.New(blobs, s.BlobPrefix, s.DocumentSizeLimit)
	var events []cloudevent.StoredEvent
	for dec := json.NewDecoder(in); ; {
		var ev cloudevent.RawEvent
		if err := dec.Decode(&ev); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return err
		}
		stored, err := splitter.MaybeSplit(ctx, ev)
		if err != nil {
			return err
		}
		events = append(events, stored)
	}
	lk, err := lake.Open(ctx, lake.Config{CatalogDSN: s.LakeCatalogDSN, DataPath: s.LakeDataPath, S3Region: s.S3Region, S3Endpoint: s.S3Endpoint,
		S3AccessKeyID: s.S3AccessKeyID, S3SecretAccessKey: s.S3SecretAccessKey, S3KMSKeyID: s.S3KMSKeyID})
	if err != nil {
		return err
	}
	defer lk.Close() //nolint:errcheck
	w, err := lk.NewWriter(ctx, lake.RawTable)
	if err != nil {
		return err
	}
	defer w.Close() //nolint:errcheck
	return w.WriteBundle(ctx, events)
}
