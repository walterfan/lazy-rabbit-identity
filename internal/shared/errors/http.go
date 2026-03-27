package errors

import "net/http"

// HTTPStatus returns an HTTP status code for a typed application error.
func HTTPStatus(err error) int {
	appErr, ok := IsAppError(err)
	if !ok {
		return http.StatusInternalServerError
	}

	switch appErr.Code {
	case ErrValidation.Code, ErrBadRequest.Code:
		return http.StatusBadRequest
	case ErrUnauthorized.Code:
		return http.StatusUnauthorized
	case ErrForbidden.Code:
		return http.StatusForbidden
	case ErrNotFound.Code:
		return http.StatusNotFound
	case ErrConflict.Code, ErrAlreadyExists.Code:
		return http.StatusConflict
	default:
		return http.StatusInternalServerError
	}
}

// PublicMessage returns the safe message to return to clients.
func PublicMessage(err error) string {
	appErr, ok := IsAppError(err)
	if !ok {
		if err == nil {
			return "internal server error"
		}
		return err.Error()
	}
	return appErr.Message
}
