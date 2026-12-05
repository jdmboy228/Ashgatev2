package logging

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"syscall"
	"testing"
)

func TestExplainedErrorMessageAndUnwrap(t *testing.T) {
	cause := errors.New("dial tcp 203.0.113.10:443: connect: connection refused")
	err := NewExplainedError(cause, "VLESS: сервер отклонил соединение")
	if err.Error() != "VLESS: сервер отклонил соединение" {
		t.Fatalf("Error() = %q", err.Error())
	}
	if !errors.Is(err, cause) {
		t.Fatal("errors.Is lost the cause")
	}
	if got := errors.Unwrap(err); got != cause {
		t.Fatalf("Unwrap() = %v, want the original cause", got)
	}
	var ex *ExplainedError
	if !errors.As(err, &ex) {
		t.Fatal("errors.As did not find *ExplainedError")
	}
	if ex.Unwrap() != cause || ex.Error() != err.Error() {
		t.Fatalf("wrapper = %+v", ex)
	}

	// A nil cause is legal and Unwrap stays nil.
	bare := NewExplainedError(nil, "VLESS: сервер не ответил")
	if bare.Error() != "VLESS: сервер не ответил" || errors.Unwrap(bare) != nil {
		t.Fatalf("bare wrapper = %q, unwrap %v", bare.Error(), errors.Unwrap(bare))
	}
}

func TestExplainedErrorFields(t *testing.T) {
	cause := &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
	err := NewExplainedError(cause, "VLESS: сервер отклонил соединение")

	if got := errorTypeName(err); got != "*net.OpError" {
		t.Fatalf("err_type = %q, want *net.OpError", got)
	}
	// The wrapper's own message must not replace the cause's type.
	if got := errorTypeName(err); got == "*logging.ExplainedError" {
		t.Fatalf("err_type still names the wrapper: %q", got)
	}

	chain := errorChain(err)
	if len(chain) < 2 {
		t.Fatalf("err_chain = %#v, want the wrapper and its cause", chain)
	}
	if chain[0] != "VLESS: сервер отклонил соединение" || chain[1] != cause.Error() {
		t.Fatalf("err_chain = %#v", chain)
	}

	wantCode := "win32:" + strconv.FormatUint(uint64(syscall.ECONNREFUSED), 10)
	if got := errorCode(err); got != wantCode {
		t.Fatalf("err_code = %q, want %q", got, wantCode)
	}

	// Deadline is classified through the wrapper.
	deadline := NewExplainedError(fmt.Errorf("dial: %w", context.DeadlineExceeded), "VLESS: нет ответа от сервера (таймаут)")
	if got := errorCode(deadline); got != "ctx:deadline" {
		t.Fatalf("deadline err_code = %q", got)
	}
	if got := errorTypeName(deadline); got == "" || got == "*logging.ExplainedError" {
		t.Fatalf("deadline err_type = %q", got)
	}

	// No cause: no type and no code, but the message is still the chain.
	bare := NewExplainedError(nil, "VLESS: сервер не ответил")
	if got := errorTypeName(bare); got != "" {
		t.Fatalf("bare err_type = %q, want empty", got)
	}
	if got := errorCode(bare); got != "" {
		t.Fatalf("bare err_code = %q, want empty", got)
	}
	if chain := errorChain(bare); len(chain) != 1 || chain[0] != bare.Error() {
		t.Fatalf("bare err_chain = %#v", chain)
	}
}

// TestErrorCodePrefersErrnoOverTimeout records the existing priority: a
// syscall.Errno is checked before net.Error.Timeout(), so a timeout errno is
// reported as an errno code, not net:timeout. The priority is intentional and
// unchanged.
func TestErrorCodePrefersErrnoOverTimeout(t *testing.T) {
	err := NewExplainedError(syscall.ETIMEDOUT, "VLESS: нет ответа от сервера (таймаут)")
	want := "win32:" + strconv.FormatUint(uint64(syscall.ETIMEDOUT), 10)
	if got := errorCode(err); got != want {
		t.Fatalf("err_code = %q, want errno %q before net:timeout", got, want)
	}
}

func TestExplainedErrorWithCodeFallbackAndPriority(t *testing.T) {
	closedPipe := errors.New("connection ends > io: read/write on closed pipe")
	explained := NewExplainedErrorWithCode(closedPipe, "net:unreachable", "VLESS: нет подключения к сети")
	if explained.Error() != "VLESS: нет подключения к сети" {
		t.Fatalf("Error() = %q", explained.Error())
	}
	if !errors.Is(explained, closedPipe) {
		t.Fatal("errors.Is lost closedPipe")
	}
	var ex *ExplainedError
	if !errors.As(explained, &ex) || ex.Code() != "net:unreachable" {
		t.Fatalf("Code() = %v, want net:unreachable", ex)
	}
	if got := ExplainedCode(explained); got != "net:unreachable" {
		t.Fatalf("ExplainedCode = %q, want net:unreachable", got)
	}
	if got := errorCode(explained); got != "net:unreachable" {
		t.Fatalf("errorCode(closedPipe) = %q, want net:unreachable", got)
	}

	// Concrete causes still take precedence over the fallback code.
	withErrno := NewExplainedErrorWithCode(fmt.Errorf("dial: %w", syscall.ECONNREFUSED), "net:refused", "VLESS: сервер отклонил соединение")
	wantErrno := "win32:" + strconv.FormatUint(uint64(syscall.ECONNREFUSED), 10)
	if got := errorCode(withErrno); got != wantErrno {
		t.Fatalf("errorCode(withErrno) = %q, want %q", got, wantErrno)
	}
	withDeadline := NewExplainedErrorWithCode(fmt.Errorf("dial: %w", context.DeadlineExceeded), "net:timeout", "VLESS: нет ответа от сервера (таймаут)")
	if got := errorCode(withDeadline); got != "ctx:deadline" {
		t.Fatalf("errorCode(withDeadline) = %q, want ctx:deadline", got)
	}
	withCancel := NewExplainedErrorWithCode(context.Canceled, "net:refused", "cancelled")
	if got := errorCode(withCancel); got != "ctx:canceled" {
		t.Fatalf("errorCode(withCancel) = %q, want ctx:canceled", got)
	}
	withNetTimeout := NewExplainedErrorWithCode(timeoutError{}, "net:refused", "timeout")
	if got := errorCode(withNetTimeout); got != "net:timeout" {
		t.Fatalf("errorCode(withNetTimeout) = %q, want net:timeout", got)
	}

	// Wrapped and nested ExplainedErrors keep the fallback code reachable.
	outer := NewExplainedError(fmt.Errorf("wrap: %w", explained), "outer")
	if got := errorCode(outer); got != "net:unreachable" {
		t.Fatalf("errorCode(nested) = %q, want net:unreachable", got)
	}
	joined := errors.Join(errors.New("other"), explained)
	if got := errorCode(joined); got != "net:unreachable" {
		t.Fatalf("errorCode(joined) = %q, want net:unreachable", got)
	}

	// Fallback net:timeout classifies the operation result as timeout.
	xhttpTimeout := NewExplainedErrorWithCode(closedPipe, "net:timeout", "VLESS: нет ответа от сервера (таймаут)")
	if got := ClassifyResult(xhttpTimeout); got != "timeout" {
		t.Fatalf("ClassifyResult(xhttpTimeout) = %q, want timeout", got)
	}
}
