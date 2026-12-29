package model_test

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/stretchr/testify/assert"
)

const (
	testTime = "2021-01-01T00:00:00Z"
)

func TestEventResult_Pb(t *testing.T) {
	events := []*model.Event{
		{
			ID:          xdb.NewID(1),
			OrgID:       xdb.NewID(2),
			Type:        pb.EventType_OrgCreated,
			Title:       "Test Event",
			Description: xdb.NULLString("Test Description"),
			Metadata:    xdb.Metadata{"key": "value"},
			Source:      xdb.NULLString("Test Source"),
		},
	}

	result := &model.EventResult{
		Rows:        events,
		HasNextPage: true,
		Cursor:      "123",
	}

	resPb := result.Pb()
	assert.Equal(t, len(events), len(resPb.Events))
	assert.Equal(t, &pb.NextPage{
		Cursor: "123",
	}, resPb.NextPage)
}

func TestEvent_Pb(t *testing.T) {
	event := &model.Event{
		ID:          xdb.NewID(1),
		OrgID:       xdb.NewID(2),
		Type:        pb.EventType_OrgCreated,
		Title:       "Test Event",
		Description: xdb.NULLString("Test Description"),
		Metadata:    xdb.Metadata{"key": "value"},
		Source:      xdb.NULLString("Test Source"),
		CreatedAt:   xdb.ParseTime(testTime),
		ReferenceID: xdb.NewID(3),
		Email:       xdb.NULLString("test@example.com"),
	}

	assert.Equal(t, &pb.Event{
		ID:          xdb.NewID(1).String(),
		OrgID:       xdb.NewID(2).String(),
		Type:        pb.EventType_OrgCreated,
		Title:       "Test Event",
		Description: "Test Description",
		Metadata:    []*pb.KVPair{{Key: "key", Value: "value"}},
		CreatedAt:   testTime,
		ReferenceID: xdb.NewID(3).String(),
		Email:       "test@example.com",
		Source:      "Test Source",
	}, event.Pb())
}

// TestEvent_Validate_Columns covers what the table of the events does not
// record, and what it records at the limit of a column: the limits are
// counted in characters
func TestEvent_Validate_Columns(t *testing.T) {
	t.Parallel()
	const notText = ": a NUL character or bytes that are not UTF-8"
	for _, tc := range []struct {
		name string
		mod  func(m *model.Event)
		// err is the refusal; empty for an event that is recorded
		err string
	}{
		{
			name: "longest email",
			mod:  func(m *model.Event) { m.Email = xdb.NULLString(strings.Repeat("e", xdb.MaxLenForEmail)) },
		},
		{
			name: "longest email of characters of two bytes",
			mod:  func(m *model.Event) { m.Email = xdb.NULLString(strings.Repeat("é", xdb.MaxLenForEmail)) },
		},
		{
			name: "email that is too long",
			mod:  func(m *model.Event) { m.Email = xdb.NULLString(strings.Repeat("e", xdb.MaxLenForEmail+1)) },
			err:  "invalid email length: 161",
		},
		{
			name: "email with a NUL character",
			mod:  func(m *model.Event) { m.Email = "a\x00@example.com" },
			err:  "invalid email" + notText,
		},
		{
			name: "email that is not UTF-8",
			mod:  func(m *model.Event) { m.Email = "a\xff@example.com" },
			err:  "invalid email" + notText,
		},
		{
			name: "longest source",
			mod:  func(m *model.Event) { m.Source = xdb.NULLString(strings.Repeat("s", model.MaxLenForEventSource)) },
		},
		{
			name: "source that is too long",
			mod:  func(m *model.Event) { m.Source = xdb.NULLString(strings.Repeat("s", model.MaxLenForEventSource+1)) },
			err:  "invalid source length: 257",
		},
		{
			name: "source with a NUL character",
			mod:  func(m *model.Event) { m.Source = "ca\x00" },
			err:  "invalid source" + notText,
		},
		{
			name: "source that is not UTF-8",
			mod:  func(m *model.Event) { m.Source = "ca\xff" },
			err:  "invalid source" + notText,
		},
		{
			name: "long description",
			mod:  func(m *model.Event) { m.Description = xdb.NULLString(strings.Repeat("d", 1<<16)) },
		},
		{
			name: "description with a NUL character",
			mod:  func(m *model.Event) { m.Description = "issued\x00" },
			err:  "invalid description" + notText,
		},
		{
			name: "description that is not UTF-8",
			mod:  func(m *model.Event) { m.Description = "issued\xff" },
			err:  "invalid description" + notText,
		},
		{
			// the insert cuts it
			name: "long title",
			mod:  func(m *model.Event) { m.Title = strings.Repeat("t", 300) },
		},
		{
			name: "title with a NUL character",
			mod:  func(m *model.Event) { m.Title = "Issued\x00" },
			err:  "invalid title" + notText,
		},
		{
			name: "title that is not UTF-8",
			mod:  func(m *model.Event) { m.Title = "Issued\xff" },
			err:  "invalid title" + notText,
		},
		{
			name: "metadata",
			mod: func(m *model.Event) {
				m.Metadata = xdb.Metadata{
					"ünïcode": "日本語",
					"":        "",
				}
			},
		},
		{
			// the insert would record U+FFFD in the place of the byte
			name: "metadata value that is not UTF-8",
			mod: func(m *model.Event) {
				m.Metadata = xdb.Metadata{
					"key": "a\xffb",
				}
			},
			err: "invalid metadata" + notText,
		},
		{
			name: "metadata name that is not UTF-8",
			mod: func(m *model.Event) {
				m.Metadata = xdb.Metadata{
					"k\xffey": "ab",
				}
			},
			err: "invalid metadata" + notText,
		},
		{
			name: "metadata value with a NUL character",
			mod: func(m *model.Event) {
				m.Metadata = xdb.Metadata{
					"key": "a\x00b",
				}
			},
			err: "invalid metadata" + notText,
		},
		{
			name: "metadata name with a NUL character",
			mod: func(m *model.Event) {
				m.Metadata = xdb.Metadata{
					"k\x00ey": "ab",
				}
			},
			err: "invalid metadata" + notText,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := &model.Event{
				Title:       "Certificate issued",
				Type:        pb.EventType_CertificateIssued,
				Description: "certificate issued",
				Email:       "caller@example.com",
				Source:      "ca",
			}
			tc.mod(m)
			err := m.Validate()
			if tc.err == "" {
				assert.NoError(t, err)
				return
			}
			assert.EqualError(t, err, tc.err)
		})
	}
}

func TestEvent_Validate(t *testing.T) {
	event := &model.Event{
		Title: "Test Event",
		Type:  pb.EventType_OrgCreated,
	}
	assert.NoError(t, event.Validate())

	event = &model.Event{
		Title: "",
		Type:  pb.EventType_Unknown,
	}
	assert.EqualError(t, event.Validate(), "invalid title")

	event = &model.Event{
		Title: "Test Event",
		Type:  pb.EventType_Unknown,
	}
	assert.EqualError(t, event.Validate(), "invalid type")
}

// TestCutText covers the cut of a text to the bytes of its column: it never
// divides a character, whose part PostgreSQL does not store
func TestCutText(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		val  string
		max  int
		exp  string
	}{
		{
			name: "empty",
			max:  4,
		},
		{
			name: "shorter",
			val:  "abc",
			max:  4,
			exp:  "abc",
		},
		{
			name: "as long",
			val:  "abcd",
			max:  4,
			exp:  "abcd",
		},
		{
			name: "longer",
			val:  "abcde",
			max:  4,
			exp:  "abcd",
		},
		{
			name: "as long, with a character of two bytes at its end",
			val:  "abé",
			max:  4,
			exp:  "abé",
		},
		{
			name: "cut after a character of two bytes",
			val:  "abéd",
			max:  4,
			exp:  "abé",
		},
		{
			name: "cut in a character of two bytes",
			val:  "abcé",
			max:  4,
			exp:  "abc",
		},
		{
			name: "cut after the first byte of a character of three",
			val:  "abc€",
			max:  4,
			exp:  "abc",
		},
		{
			name: "cut after the second byte of a character of three",
			val:  "ab€",
			max:  4,
			exp:  "ab",
		},
		{
			name: "cut in a character of four bytes",
			val:  "a𝄞",
			max:  4,
			exp:  "a",
		},
		{
			name: "cut in the only character",
			val:  "€",
			max:  2,
		},
		{
			name: "nothing kept",
			val:  "abc",
		},
		{
			name: "limit below zero",
			val:  "abc",
			max:  -1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := model.CutText(tc.val, tc.max)
			assert.Equal(t, tc.exp, got)
			assert.LessOrEqual(t, len(got), max(tc.max, 0))
			assert.True(t, utf8.ValidString(got))
			assert.True(t, strings.HasPrefix(tc.val, got))
		})
	}
}
