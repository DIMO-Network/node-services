package rpc

import (
	"context"
	"errors"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// InternalErrorMessage is what callers see in place of a server-side failure.
const InternalErrorMessage = "internal error"

// MaskInternalErrors replaces the message of Internal, Unknown and DataLoss
// errors, and of errors that carry no gRPC status, so S3, DuckDB and panic
// text never reaches a caller. Chain it outside the logging interceptor: the
// log keeps the full error, the caller gets only the code.
func MaskInternalErrors(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	resp, err := handler(ctx, req)
	if err == nil {
		return resp, nil
	}
	return resp, maskError(err)
}

func maskError(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return status.FromContextError(err).Err()
	}
	st, ok := status.FromError(err)
	if !ok {
		return status.Error(codes.Internal, InternalErrorMessage)
	}
	switch st.Code() {
	case codes.Internal, codes.Unknown, codes.DataLoss:
		return status.Error(st.Code(), InternalErrorMessage)
	default:
		return err
	}
}
