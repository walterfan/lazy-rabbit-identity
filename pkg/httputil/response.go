// Package httputil provides unified HTTP response helpers for JSON APIs.
//
// All API responses follow a consistent envelope format:
//
//	{
//	    "data": { ... },       // present on success
//	    "error": {             // present on failure
//	        "code": "NOT_FOUND",
//	        "message": "resource not found"
//	    }
//	}
//
// Example usage:
//
//	func GetUser(w http.ResponseWriter, r *http.Request) {
//	    user, err := service.FindUser(id)
//	    if err != nil {
//	        httputil.Error(w, http.StatusNotFound, "NOT_FOUND", "user not found")
//	        return
//	    }
//	    httputil.JSON(w, http.StatusOK, user)
//	}
package httputil

import (
	"encoding/json"
	"net/http"
)

// Response is the standard API response envelope.
// On success, Data is populated and Error is nil.
// On failure, Error is populated and Data is nil.
type Response struct {
	// Data contains the response payload on success.
	Data interface{} `json:"data,omitempty"`
	// Error contains error details on failure.
	Error *ErrorBody `json:"error,omitempty"`
}

// ErrorBody contains structured error information.
type ErrorBody struct {
	// Code is a machine-readable error code (e.g., "NOT_FOUND", "VALIDATION_ERROR").
	Code string `json:"code"`
	// Message is a human-readable error description.
	Message string `json:"message"`
}

// JSON writes a success response with the given HTTP status code and data payload.
// The response is wrapped in the standard envelope: {"data": ...}.
func JSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)

	resp := Response{Data: data}
	_ = json.NewEncoder(w).Encode(resp)
}

// Error writes an error response with the given HTTP status code, error code, and message.
// The response is wrapped in the standard envelope: {"error": {"code": ..., "message": ...}}.
func Error(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)

	resp := Response{
		Error: &ErrorBody{
			Code:    code,
			Message: message,
		},
	}
	_ = json.NewEncoder(w).Encode(resp)
}

// NoContent writes a 204 No Content response with no body.
func NoContent(w http.ResponseWriter) {
	w.WriteHeader(http.StatusNoContent)
}

// Created writes a 201 Created response with the given data payload.
func Created(w http.ResponseWriter, data interface{}) {
	JSON(w, http.StatusCreated, data)
}
