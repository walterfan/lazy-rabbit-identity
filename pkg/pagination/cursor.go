// Package pagination provides cursor-based pagination utilities.
//
// Cursor-based pagination is preferred over offset-based pagination for APIs
// because it provides stable results even when data is being inserted or deleted.
//
// The cursor encodes the last seen item's ID and creation timestamp into a
// base64-encoded string that can be passed as a query parameter.
//
// Example usage:
//
//	// Encode a cursor from the last item in a result set
//	cursor := pagination.EncodeCursor("item-123", item.CreatedAt)
//
//	// Decode a cursor from a query parameter
//	id, createdAt, err := pagination.DecodeCursor(cursor)
package pagination

import (
	"encoding/base64"
	"fmt"
	"strings"
	"time"
)

// cursorSeparator is the delimiter between ID and timestamp in the encoded cursor.
const cursorSeparator = "|"

// timeFormat is the time layout used for cursor encoding.
const timeFormat = time.RFC3339Nano

// EncodeCursor encodes an item ID and creation timestamp into a base64 cursor string.
// The cursor is URL-safe and can be used directly as a query parameter value.
func EncodeCursor(id string, createdAt time.Time) string {
	raw := id + cursorSeparator + createdAt.UTC().Format(timeFormat)
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

// DecodeCursor decodes a base64 cursor string back into an item ID and creation timestamp.
// Returns an error if the cursor is malformed or contains an invalid timestamp.
func DecodeCursor(cursor string) (id string, createdAt time.Time, err error) {
	if cursor == "" {
		return "", time.Time{}, fmt.Errorf("pagination: empty cursor")
	}

	data, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("pagination: decode cursor: %w", err)
	}

	parts := strings.SplitN(string(data), cursorSeparator, 2)
	if len(parts) != 2 {
		return "", time.Time{}, fmt.Errorf("pagination: invalid cursor format")
	}

	id = parts[0]
	if id == "" {
		return "", time.Time{}, fmt.Errorf("pagination: empty ID in cursor")
	}

	createdAt, err = time.Parse(timeFormat, parts[1])
	if err != nil {
		return "", time.Time{}, fmt.Errorf("pagination: parse cursor timestamp: %w", err)
	}

	return id, createdAt, nil
}
