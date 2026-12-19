package rpc

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/node-services/dq/pkg/eventrepo"
	"github.com/DIMO-Network/node-services/dq/pkg/grpc"
	"github.com/stretchr/testify/require"
	grpcpkg "google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func TestMaskInternalErrors(t *testing.T) {
	leak := "duckdb: IO Error: s3://dimo-storage-prod/secret-key AccessDenied"
	tests := []struct {
		name     string
		err      error
		wantCode codes.Code
		wantMsg  string
	}{
		{"internal with S3/DuckDB text", status.Errorf(codes.Internal, "failed to get objects: %s", leak), codes.Internal, InternalErrorMessage},
		{"unknown", status.Error(codes.Unknown, leak), codes.Unknown, InternalErrorMessage},
		{"data loss", status.Error(codes.DataLoss, leak), codes.DataLoss, InternalErrorMessage},
		{"panic recovery text", status.Errorf(codes.Internal, "runtime error: index out of range"), codes.Internal, InternalErrorMessage},
		{"plain error", errors.New(leak), codes.Internal, InternalErrorMessage},
		{"not found keeps its message", status.Error(codes.NotFound, "no index key Found"), codes.NotFound, "no index key Found"},
		{"invalid argument passes", status.Error(codes.InvalidArgument, "limit must be positive"), codes.InvalidArgument, "limit must be positive"},
		{"permission denied passes", status.Error(codes.PermissionDenied, "no access"), codes.PermissionDenied, "no access"},
		{"resource exhausted passes", status.Error(codes.ResourceExhausted, "busy"), codes.ResourceExhausted, "busy"},
		{"unauthenticated passes", status.Error(codes.Unauthenticated, "bad token"), codes.Unauthenticated, "bad token"},
		{"canceled", context.Canceled, codes.Canceled, ""},
		{"deadline", fmt.Errorf("query: %w", context.DeadlineExceeded), codes.DeadlineExceeded, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, got := MaskInternalErrors(context.Background(), nil, &grpcpkg.UnaryServerInfo{},
				func(context.Context, any) (any, error) { return nil, tt.err })
			st := status.Convert(got)
			if st.Code() != tt.wantCode {
				t.Fatalf("code %v, want %v", st.Code(), tt.wantCode)
			}
			if tt.wantMsg != "" && st.Message() != tt.wantMsg {
				t.Fatalf("message %q, want %q", st.Message(), tt.wantMsg)
			}
			if strings.Contains(st.Message(), "dimo-storage-prod") || strings.Contains(st.Message(), "duckdb") {
				t.Fatalf("message leaks text: %q", st.Message())
			}
		})
	}
}

func TestMaskInternalErrorsPassesSuccess(t *testing.T) {
	resp, err := MaskInternalErrors(context.Background(), nil, &grpcpkg.UnaryServerInfo{},
		func(context.Context, any) (any, error) { return "ok", nil })
	if err != nil || resp != "ok" {
		t.Fatalf("got %v, %v", resp, err)
	}
}

// leakyEventService fails every index list with a wrapped sql.ErrNoRows whose
// text carries an internal location.
type leakyEventService struct{ emptyEventService }

func (leakyEventService) ListIndexes(context.Context, int, *grpc.SearchOptions) ([]cloudevent.CloudEvent[eventrepo.ObjectInfo], error) {
	return nil, fmt.Errorf("duckdb: s3://secret: %w", sql.ErrNoRows)
}

func TestNotFoundOmitsCause(t *testing.T) {
	s := NewServer(leakyEventService{})
	_, err := s.ListIndexes(ctxWithSubject(authSubjA), &grpc.ListIndexesRequest{
		Options: &grpc.SearchOptions{Subject: wrapperspb.String(authSubjA)},
	})
	require.Error(t, err)
	st := status.Convert(err)
	require.Equal(t, codes.NotFound, st.Code())
	require.NotContains(t, st.Message(), "secret")
}
