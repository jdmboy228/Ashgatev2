package logging

// ExplainedError is an error with a human-readable explanation. Error returns
// the explanation, while Unwrap returns the original cause, so errors.Is and
// errors.As still reach the dial or syscall error that actually failed.
type ExplainedError struct {
	msg   string
	cause error
}

// NewExplainedError wraps cause with msg. The cause comes first so call sites
// read NewExplainedError(err, "VLESS: ..."); msg is the text shown to the user.
// A nil cause is allowed: the wrapper then explains a failure that has no
// concrete error behind it.
func NewExplainedError(cause error, msg string) error {
	return &ExplainedError{msg: msg, cause: cause}
}

// Error returns the explanation, not the cause's text.
func (e *ExplainedError) Error() string {
	if e == nil {
		return ""
	}
	return e.msg
}

// Unwrap returns the original cause, or nil when there is none.
func (e *ExplainedError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}
