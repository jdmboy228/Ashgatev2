package logging

// ExplainedError is an error with a human-readable explanation. Error returns
// the explanation, while Unwrap returns the original cause, so errors.Is and
// errors.As still reach the dial or syscall error that actually failed.
type ExplainedError struct {
	msg   string
	code  string
	cause error
}

// NewExplainedError wraps cause with msg. The cause comes first so call sites
// read NewExplainedError(err, "VLESS: ..."); msg is the text shown to the user.
// A nil cause is allowed: the wrapper then explains a failure that has no
// concrete error behind it.
func NewExplainedError(cause error, msg string) error {
	return &ExplainedError{msg: msg, cause: cause}
}

// NewExplainedErrorWithCode wraps cause with msg and attaches a fallback
// machine err_code used when cause itself does not yield a more specific code
// (context, syscall.Errno, or net.Error timeout).
func NewExplainedErrorWithCode(cause error, code, msg string) error {
	return &ExplainedError{msg: msg, code: code, cause: cause}
}

// Error returns the explanation, not the cause's text.
func (e *ExplainedError) Error() string {
	if e == nil {
		return ""
	}
	return e.msg
}

// Code returns the fallback machine err_code, or "" when unset.
func (e *ExplainedError) Code() string {
	if e == nil {
		return ""
	}
	return e.code
}

// Unwrap returns the original cause, or nil when there is none.
func (e *ExplainedError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}

// ExplainedCode returns the first non-empty fallback code carried by an
// *ExplainedError in err's unwrap tree, or "" when none is present.
func ExplainedCode(err error) string {
	return explainedCode(err, 0)
}

func explainedCode(err error, depth int) string {
	for err != nil && depth <= 32 {
		if ex, ok := err.(*ExplainedError); ok && ex.code != "" {
			return ex.code
		}
		switch u := err.(type) {
		case interface{ Unwrap() error }:
			err = u.Unwrap()
			depth++
		case interface{ Unwrap() []error }:
			for _, child := range u.Unwrap() {
				if c := explainedCode(child, depth+1); c != "" {
					return c
				}
			}
			return ""
		default:
			return ""
		}
	}
	return ""
}
