package pagination

import (
	"testing"
	"time"
)

func TestEncodeDecode(t *testing.T) {
	id := "item-abc-123"
	createdAt := time.Date(2025, 3, 15, 10, 30, 0, 0, time.UTC)

	cursor := EncodeCursor(id, createdAt)
	if cursor == "" {
		t.Fatal("EncodeCursor returned empty string")
	}

	gotID, gotTime, err := DecodeCursor(cursor)
	if err != nil {
		t.Fatalf("DecodeCursor: %v", err)
	}
	if gotID != id {
		t.Errorf("ID = %q, want %q", gotID, id)
	}
	if !gotTime.Equal(createdAt) {
		t.Errorf("CreatedAt = %v, want %v", gotTime, createdAt)
	}
}

func TestDecodeCursor_Empty(t *testing.T) {
	_, _, err := DecodeCursor("")
	if err == nil {
		t.Fatal("DecodeCursor should fail for empty cursor")
	}
}

func TestDecodeCursor_Invalid(t *testing.T) {
	_, _, err := DecodeCursor("not-valid-base64!!!")
	if err == nil {
		t.Fatal("DecodeCursor should fail for invalid base64")
	}
}

func TestDecodeCursor_MalformedContent(t *testing.T) {
	// Valid base64 but no separator
	_, _, err := DecodeCursor("bm9zZXBhcmF0b3I")
	if err == nil {
		t.Fatal("DecodeCursor should fail for malformed content")
	}
}

func TestEncodeCursor_Roundtrip_NanoSecondPrecision(t *testing.T) {
	id := "nano-test"
	createdAt := time.Date(2025, 6, 1, 12, 0, 0, 123456789, time.UTC)

	cursor := EncodeCursor(id, createdAt)
	gotID, gotTime, err := DecodeCursor(cursor)
	if err != nil {
		t.Fatalf("DecodeCursor: %v", err)
	}
	if gotID != id {
		t.Errorf("ID = %q, want %q", gotID, id)
	}
	if !gotTime.Equal(createdAt) {
		t.Errorf("CreatedAt = %v, want %v", gotTime, createdAt)
	}
}
