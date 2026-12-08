package protocol

import "net/http"

// ManagedProtocol must be acknowledged for the exact Cloud session before the
// host may expose its listener or start the hosted command.
const ManagedProtocol = "cloud_v1"

// The service's error codes, each answered with one HTTP status. A response
// body is never shown to anyone; only these codes are read from it.
const (
	CodeInvalidRequest      = "invalid_request"      // 400
	CodeInvalidCredential   = "invalid_credential"   // 401
	CodeForbidden           = "forbidden"            // 403
	CodeDestinationOccupied = "destination_occupied" // 409
	CodeDifferentLogin      = "different_login"      // 409
	CodePredecessorChanged  = "predecessor_changed"  // 409
	CodeOperationConflict   = "operation_conflict"   // 409
	CodeExpired             = "expired"              // 410
	CodeRateLimited         = "rate_limited"         // 429
	CodeUnavailable         = "unavailable"          // 503

	// A service whose GitHub sign-in is not set up yet answers a login with this code.
	CodeLocalOAuthUnconfigured = "local_oauth_unconfigured" // 503

	CodeLimitExceeded     = "limit_exceeded"       // 429, the body is a LimitError
	CodeDestinationTaken  = "destination_taken"    // 409, a generated name already exists
	CodeAccountSuspended  = "account_suspended"    // 403, from a start or a login poll
	CodeGrantUserNotFound = "grant_user_not_found" // 400, the body adds "github_user"
	CodeGrantHasNoKeys    = "grant_has_no_keys"    // 400, the body adds "github_user"
	CodeGitHubUnavailable = "github_unavailable"   // 503
)

// LimitError is the body of a limit_exceeded response: which limit was hit and
// its maximum.
type LimitError struct {
	Code    string `json:"code"`    // CodeLimitExceeded
	Limit   string `json:"limit"`   // the limit's name
	Maximum int    `json:"maximum"` // what it allows
}

// ErrorCodeFor reports whether code is one the service answers with status.
func ErrorCodeFor(status int, code string) bool {
	switch code {
	case CodeInvalidRequest, CodeGrantUserNotFound, CodeGrantHasNoKeys:
		return status == http.StatusBadRequest
	case CodeInvalidCredential:
		return status == http.StatusUnauthorized
	case CodeForbidden, CodeAccountSuspended:
		return status == http.StatusForbidden
	case CodeDestinationOccupied, CodeDifferentLogin, CodePredecessorChanged, CodeOperationConflict, CodeDestinationTaken:
		return status == http.StatusConflict
	case CodeExpired:
		return status == http.StatusGone
	case CodeRateLimited, CodeLimitExceeded:
		return status == http.StatusTooManyRequests
	case CodeUnavailable, CodeGitHubUnavailable, CodeLocalOAuthUnconfigured:
		return status == http.StatusServiceUnavailable
	}
	return false
}
