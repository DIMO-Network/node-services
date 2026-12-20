package app

import (
	"context"
	"errors"

	"github.com/DIMO-Network/server-garage/pkg/gql/errorhandler"
	"github.com/rs/zerolog"
	"github.com/vektah/gqlparser/v2/gqlerror"
)

// errorPresenter is errorhandler.ErrorPresenter with log levels that match
// who is at fault. Caller mistakes (a bad argument, a query that does not
// validate) are routine and logged below error level; only internal server
// errors and uncoded errors, which maskRawErrors should have coded, stay at
// error. What the caller receives is the same either way.
func errorPresenter(ctx context.Context, err error) *gqlerror.Error {
	gqlErr, ok := errors.AsType[*gqlerror.Error](err)
	if !ok {
		return errorhandler.ErrorPresenter(ctx, err)
	}
	level := presentLogLevel(gqlErr)
	if level == zerolog.ErrorLevel {
		return errorhandler.ErrorPresenter(ctx, err)
	}
	zerolog.Ctx(ctx).WithLevel(level).
		Err(gqlErr.Err).
		Str("gqlPath", gqlErr.Path.String()).
		Fields(gqlErr.Extensions).
		Msg(gqlErr.Message)
	return gqlErr
}

// codeComplexityLimitExceeded is the code gqlgen's complexity limit gives a
// query over maxQueryComplexity; gqlgen does not export it.
const codeComplexityLimitExceeded = "COMPLEXITY_LIMIT_EXCEEDED"

// presentLogLevel is the level errorPresenter logs gqlErr at.
func presentLogLevel(gqlErr *gqlerror.Error) zerolog.Level {
	switch errorhandler.ErrCode(gqlErr) {
	case errorhandler.CodeNotFound,
		errorhandler.CodeGraphQLParseFailed,
		errorhandler.CodeGraphQLValidationFailed,
		codeComplexityLimitExceeded:
		return zerolog.DebugLevel
	case errorhandler.CodeBadUserInput,
		errorhandler.CodeBadRequest,
		errorhandler.CodeUnauthorized,
		errorhandler.CodeForbidden,
		errorhandler.CodeTooManyRequests:
		return zerolog.WarnLevel
	}
	// A client that hangs up mid-query fails whatever was running; the mask
	// codes that INTERNAL_SERVER_ERROR, but nothing is wrong with the server.
	if errors.Is(gqlErr, context.Canceled) {
		return zerolog.WarnLevel
	}
	return zerolog.ErrorLevel
}
