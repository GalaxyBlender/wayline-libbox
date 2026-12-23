// Package status defines the failure classes reported across the C ABI.
//
// The numeric values are part of the ABI and mirror the WLBOX_* constants in
// include/wlbox.h. Append new codes; never renumber existing ones.
package status

import (
	"context"
	"errors"
	"net"
	"os"
)

type Code int32

const (
	OK               Code = 0
	InvalidArgument  Code = 1
	InvalidConfig    Code = 2
	Unsupported      Code = 3
	PermissionDenied Code = 4
	Timeout          Code = 5
	Cancelled        Code = 6
	Rejected         Code = 7
	Network          Code = 8
	Closed           Code = 9
	Busy             Code = 10
	InvalidHandle    Code = 11
	RestartRequired  Code = 12
	NotFound         Code = 13
	Internal         Code = 14
)

// Error is a failure with an explicit class. Messages must never contain
// credentials; callers build them from validated, non-secret values.
type Error struct {
	Code    Code
	Message string
	cause   error
}

func (e *Error) Error() string { return e.Message }
func (e *Error) Unwrap() error { return e.cause }

func New(code Code, message string) *Error {
	return &Error{Code: code, Message: message}
}

// Wrap classifies cause with an explicit code, keeping it for errors.Is.
func Wrap(code Code, message string, cause error) *Error {
	if cause != nil {
		message = message + ": " + cause.Error()
	}
	return &Error{Code: code, Message: message, cause: cause}
}

// Classify maps an error returned by Go or sing-box to its failure class.
func Classify(err error) Code {
	if err == nil {
		return OK
	}
	var typed *Error
	if errors.As(err, &typed) {
		return typed.Code
	}
	switch {
	case errors.Is(err, context.Canceled):
		return Cancelled
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return Timeout
	case errors.Is(err, net.ErrClosed):
		return Closed
	case errors.Is(err, os.ErrPermission):
		return PermissionDenied
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return Timeout
	}
	return Network
}
