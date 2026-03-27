// Package errors provides unified application error types and predefined error codes.
package errors

import "fmt"

// AppError represents a structured application error with a code and message.
type AppError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Err     error  `json:"-"`
}

// Error implements the error interface.
func (e *AppError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("[%s] %s: %v", e.Code, e.Message, e.Err)
	}
	return fmt.Sprintf("[%s] %s", e.Code, e.Message)
}

// Unwrap returns the underlying error for errors.Is / errors.As support.
func (e *AppError) Unwrap() error {
	return e.Err
}

// Wrap creates a new AppError by wrapping an existing error with additional context.
func (e *AppError) Wrap(err error) *AppError {
	return &AppError{
		Code:    e.Code,
		Message: e.Message,
		Err:     err,
	}
}

// WithMessage creates a new AppError with a custom message, preserving the code.
func (e *AppError) WithMessage(msg string) *AppError {
	return &AppError{
		Code:    e.Code,
		Message: msg,
		Err:     e.Err,
	}
}

// WithMessagef creates a new AppError with a formatted custom message.
func (e *AppError) WithMessagef(format string, args ...interface{}) *AppError {
	return &AppError{
		Code:    e.Code,
		Message: fmt.Sprintf(format, args...),
		Err:     e.Err,
	}
}

// Is checks whether the target error has the same code as this AppError.
func (e *AppError) Is(target error) bool {
	t, ok := target.(*AppError)
	if !ok {
		return false
	}
	return e.Code == t.Code
}

// Predefined application errors.
var (
	ErrNotFound      = &AppError{Code: "NOT_FOUND", Message: "resource not found"}
	ErrAlreadyExists = &AppError{Code: "ALREADY_EXISTS", Message: "resource already exists"}
	ErrUnauthorized  = &AppError{Code: "UNAUTHORIZED", Message: "authentication required"}
	ErrForbidden     = &AppError{Code: "FORBIDDEN", Message: "permission denied"}
	ErrValidation    = &AppError{Code: "VALIDATION_ERROR", Message: "validation failed"}
	ErrInternal      = &AppError{Code: "INTERNAL_ERROR", Message: "internal server error"}
	ErrConflict      = &AppError{Code: "CONFLICT", Message: "resource conflict"}
	ErrBadRequest    = &AppError{Code: "BAD_REQUEST", Message: "bad request"}
)

// NewAppError creates a new AppError with the given code, message, and optional underlying error.
func NewAppError(code, message string, err error) *AppError {
	return &AppError{
		Code:    code,
		Message: message,
		Err:     err,
	}
}

// IsAppError checks if an error is an AppError and returns it.
func IsAppError(err error) (*AppError, bool) {
	if err == nil {
		return nil, false
	}
	appErr, ok := err.(*AppError)
	return appErr, ok
}
