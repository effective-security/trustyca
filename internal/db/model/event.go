package model

import (
	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/xdb"
)

// MaxLenForEventSource is the length of the source of an event, in
// characters
const MaxLenForEventSource = 256

// NextPage returns the next page of the result
func (v *EventResult) NextPage() *pb.NextPage {
	return nextPage(v.HasNextPage, v.Cursor)
}

// Pb returns pb.Events
func (v *EventResult) Pb() *pb.EventsResponse {
	res := &pb.EventsResponse{
		Events:   make([]*pb.Event, len(v.Rows)),
		NextPage: v.NextPage(),
	}
	for i, e := range v.Rows {
		res.Events[i] = e.Pb()
	}
	return res
}

// Pb returns pb.Event
func (v *Event) Pb() *pb.Event {
	evt := &pb.Event{
		ID:          v.ID.String(),
		OrgID:       v.OrgID.String(),
		ProjectID:   v.ProjectID.String(),
		Type:        v.Type,
		Title:       v.Title,
		Description: string(v.Description),
		Metadata:    pb.FlatMap(v.Metadata),
		CreatedAt:   v.CreatedAt.String(),
		ReferenceID: v.ReferenceID.String(),
		Email:       v.Email.String(),
		Source:      v.Source.String(),
	}
	return evt
}

// Validate returns an error if the database does not record the event: one
// without a title or a type, a title, a description, an email or a source
// that is not text PostgreSQL holds (a NUL character, bytes that are not
// UTF-8), an email or a source that is longer than its column, and metadata
// whose names or values are not such text (validateMetadata). It is the check of db.OrgsDb.CreateEvent, and the
// one a signing runs on the issue event of a certificate before the issuer
// signs it. The limits are counted in characters, as the columns count
// them, so no event that the table records is refused, and an error names
// the column and not its value.
//
// One value is not refused, since the insert does not refuse it: a title
// that is longer than the insert keeps, which it cuts. Metadata that is not
// UTF-8 is refused though the insert would take it: the encoding of the map
// for the jsonb column puts U+FFFD in the place of the bytes, so the event
// would be recorded with a value it was not given. No writer of the events
// gives metadata today (events.Event.Meta); one that passes on a value of a
// caller or of an identity provider checks it first, since a refused event
// that is written in the background is lost with a line in the log.
func (m *Event) Validate() error {
	if m.Title == "" {
		return errors.New("invalid title")
	}
	if m.Type == pb.EventType_Unknown {
		return errors.New("invalid type")
	}
	if err := validateText("title", m.Title); err != nil {
		return err
	}
	if err := validateText("description", string(m.Description)); err != nil {
		return err
	}
	if err := validateChars("email", string(m.Email), xdb.MaxLenForEmail); err != nil {
		return err
	}
	if err := validateChars("source", string(m.Source), MaxLenForEventSource); err != nil {
		return err
	}
	return validateMetadata("metadata", m.Metadata)
}
