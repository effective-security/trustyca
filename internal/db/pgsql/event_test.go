package pgsql_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/xdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_Event(t *testing.T) {
	owner, org := setupOwnerAndOrg(t, "Test_Event")

	const total = 50
	created := make(model.EventSlice, 0, total)
	for i := 0; i < total; i++ {
		em := &model.Event{
			OrgID:       org.ID,
			Type:        pb.EventType_Enum(i%5 + 1),
			Title:       fmt.Sprintf("Test Event %d", i),
			Description: "This is a test event",
			Email:       xdb.NULLString(owner.Email),
			Source:      xdb.NULLString(fmt.Sprintf("test-%d", i)),
			Metadata:    map[string]string{"key": "test"},
			ReferenceID: xdb.NewID(uint64(i + 1)),
		}

		event, err := provider.CreateEvent(ctx, em)
		require.NoError(t, err)
		assert.Equal(t, em.OrgID.UInt64(), event.OrgID.UInt64())
		assert.Equal(t, em.Type, event.Type)
		assert.Equal(t, em.Title, event.Title)
		assert.Equal(t, em.Description, event.Description)
		assert.Equal(t, em.Email, event.Email)
		assert.Equal(t, em.Source, event.Source)
		assert.Equal(t, em.ReferenceID.UInt64(), event.ReferenceID.UInt64())
		assert.Equal(t, em.Metadata, event.Metadata)

		created = append(created, event)

		// spread created_at so time-range filters have distinct buckets
		if i%5 == 4 {
			time.Sleep(10 * time.Millisecond)
		}
	}

	newestFirst := reverseEvents(created)

	got, err := provider.GetEvent(ctx, created[0].ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, created[0].ID, got.ID)

	_, err = provider.GetEvent(ctx, 123)
	assert.ErrorContains(t, err, "record not found")

	t.Run("newest_to_oldest", func(t *testing.T) {
		res, err := provider.ListEvents(ctx, &query.ListEventsRequest{
			OrgID: org.ID.UInt64(),
			Limit: uint32(total + 1),
		})
		require.NoError(t, err)
		require.Len(t, res.Rows, total)
		assert.False(t, res.HasNextPage)
		assert.Equal(t, eventIDs(newestFirst), eventIDs(res.Rows))
		requireNewestFirst(t, res.Rows)
	})

	t.Run("pagination", func(t *testing.T) {
		const pageSize = uint32(10)
		var loaded model.EventSlice
		req := &query.ListEventsRequest{
			OrgID: org.ID.UInt64(),
			Limit: pageSize,
		}
		// the zero cursor is the first page, and each page names the next
		for page := 0; page < 10; page++ {
			rs, err := provider.ListEvents(ctx, req)
			require.NoError(t, err)
			loaded = append(loaded, rs.Rows...)
			if !rs.HasNextPage {
				assert.Empty(t, rs.Cursor)
				break
			}
			require.Len(t, rs.Rows, int(pageSize))
			assert.NotEmpty(t, rs.Cursor)
			req.Cursor, err = query.ParseTimeCursor(rs.Cursor)
			require.NoError(t, err)
		}
		assert.Equal(t, eventIDs(newestFirst), eventIDs(loaded))
		requireNewestFirst(t, loaded)
	})

	t.Run("cursor", func(t *testing.T) {
		// the pages cross the events that share a created_at, so the
		// key continues by id within a time
		const pageSize = uint32(7)
		var loaded model.EventSlice
		req := &query.ListEventsRequest{
			OrgID: org.ID.UInt64(),
			Limit: pageSize,
		}
		for pages := 0; pages < 10; pages++ {
			rs, err := provider.ListEvents(ctx, req)
			require.NoError(t, err)
			loaded = append(loaded, rs.Rows...)
			if !rs.HasNextPage {
				assert.Empty(t, rs.Cursor)
				assert.Nil(t, rs.Pb().NextPage)
				break
			}
			require.Len(t, rs.Rows, int(pageSize))
			require.NotEmpty(t, rs.Cursor)
			assert.Equal(t, rs.Cursor, rs.Pb().NextPage.Cursor)
			req.Cursor, err = query.ParseTimeCursor(rs.Cursor)
			require.NoError(t, err)
			last := rs.Rows[len(rs.Rows)-1]
			at, ok := req.Cursor.Key()[0].(time.Time)
			require.True(t, ok)
			assert.True(t, at.Equal(time.Time(last.CreatedAt)), "the cursor keeps the time of the last row")
			assert.Equal(t, last.ID.UInt64(), req.Cursor.LastID())
		}
		assert.Equal(t, eventIDs(newestFirst), eventIDs(loaded), "the pages cover every event once")
		requireNewestFirst(t, loaded)

	})

	t.Run("filter_type", func(t *testing.T) {
		expected := filterEvents(newestFirst, func(e *model.Event) bool {
			return e.Type == pb.EventType_OrgCreated
		})
		res, err := provider.ListEvents(ctx, &query.ListEventsRequest{
			OrgID: org.ID.UInt64(),
			Type:  pb.EventType_OrgCreated,
		})
		require.NoError(t, err)
		require.Len(t, res.Rows, 10)
		assert.Equal(t, eventIDs(expected), eventIDs(res.Rows))
		for _, event := range res.Rows {
			assert.Equal(t, pb.EventType_OrgCreated, event.Type)
		}
		requireNewestFirst(t, res.Rows)
	})

	t.Run("filter_email", func(t *testing.T) {
		res, err := provider.ListEvents(ctx, &query.ListEventsRequest{
			OrgID: org.ID.UInt64(),
			Email: owner.Email,
		})
		require.NoError(t, err)
		assert.Equal(t, eventIDs(newestFirst), eventIDs(res.Rows))

		empty, err := provider.ListEvents(ctx, &query.ListEventsRequest{
			OrgID: org.ID.UInt64(),
			Email: "missing@example.com",
		})
		require.NoError(t, err)
		assert.Empty(t, empty.Rows)
	})

	t.Run("filter_source", func(t *testing.T) {
		want := created[7]
		res, err := provider.ListEvents(ctx, &query.ListEventsRequest{
			OrgID:  org.ID.UInt64(),
			Source: want.Source.String(),
		})
		require.NoError(t, err)
		require.Len(t, res.Rows, 1)
		assert.Equal(t, want.ID.UInt64(), res.Rows[0].ID.UInt64())
	})

	t.Run("filter_reference_id", func(t *testing.T) {
		want := created[7]
		res, err := provider.ListEvents(ctx, &query.ListEventsRequest{
			OrgID:       org.ID.UInt64(),
			ReferenceID: want.ReferenceID.UInt64(),
		})
		require.NoError(t, err)
		require.Len(t, res.Rows, 1)
		assert.Equal(t, want.ID.UInt64(), res.Rows[0].ID.UInt64())
	})

	t.Run("filter_time_range", func(t *testing.T) {
		after := created[5].CreatedAt.UTC()
		before := created[35].CreatedAt.UTC()
		expected := filterEvents(newestFirst, func(e *model.Event) bool {
			ts := e.CreatedAt.UTC()
			return !ts.Before(after) && ts.Before(before)
		})

		res, err := provider.ListEvents(ctx, &query.ListEventsRequest{
			OrgID:  org.ID.UInt64(),
			After:  &after,
			Before: &before,
		})
		require.NoError(t, err)
		assert.Equal(t, eventIDs(expected), eventIDs(res.Rows))
		requireNewestFirst(t, res.Rows)
		for _, event := range res.Rows {
			ts := event.CreatedAt.UTC()
			assert.False(t, ts.Before(after))
			assert.True(t, ts.Before(before))
		}
	})

	t.Run("filter_unknown_org", func(t *testing.T) {
		res, err := provider.ListEvents(ctx, &query.ListEventsRequest{
			OrgID: provider.NextID().UInt64(),
		})
		require.NoError(t, err)
		assert.Empty(t, res.Rows)
	})
}

// Test_EventWithoutMetadata covers events built without metadata, as most
// services emit them: the NOT NULL metadata column gets an empty object
// Test_Event_VisibleProjects lists the org-wide events and the events of
// some projects, as the orgs service does for a member with project grants
// only
func Test_Event_VisibleProjects(t *testing.T) {
	owner, org := setupOwnerAndOrg(t, "Test_Event_Projects")
	project, err := provider.RegisterProject(ctx, &model.Project{OrgID: org.ID, Name: "Events"})
	require.NoError(t, err)
	other, err := provider.RegisterProject(ctx, &model.Project{OrgID: org.ID, Name: "Other"})
	require.NoError(t, err)

	create := func(projectID xdb.ID, title string) uint64 {
		evt, err := provider.CreateEvent(ctx, &model.Event{
			OrgID:     org.ID,
			ProjectID: projectID,
			Type:      pb.EventType_ProjectUpdated,
			Title:     title,
			Email:     xdb.NULLString(owner.Email),
			Source:    xdb.NULLString("test"),
		})
		require.NoError(t, err)
		return evt.ID.UInt64()
	}
	orgWide := create(xdb.ID(0), "org-wide")
	inProject := create(project.ID, "project")
	inOther := create(other.ID, "other")

	list := func(req *query.ListEventsRequest) []uint64 {
		req.OrgID = org.ID.UInt64()
		req.Limit = 10
		res, err := provider.ListEvents(ctx, req)
		require.NoError(t, err)
		assert.False(t, res.HasNextPage)
		requireNewestFirst(t, res.Rows)
		return eventIDs(res.Rows)
	}
	// no project filter: every event of the org
	assert.Equal(t, []uint64{inOther, inProject, orgWide}, list(&query.ListEventsRequest{}))
	// the org-wide events and the events of one project
	assert.Equal(t, []uint64{inProject, orgWide}, list(&query.ListEventsRequest{ProjectIDs: []uint64{project.ID.UInt64()}}))
	// the org-wide events only
	assert.Equal(t, []uint64{orgWide}, list(&query.ListEventsRequest{ProjectIDs: []uint64{}}))
	// an exact project takes precedence
	assert.Equal(t, []uint64{inOther}, list(&query.ListEventsRequest{ProjectID: other.ID.UInt64(), ProjectIDs: []uint64{project.ID.UInt64()}}))
}

func Test_EventWithoutMetadata(t *testing.T) {
	owner, org := setupOwnerAndOrg(t, "Test_EventWithoutMetadata")

	event, err := provider.CreateEvent(ctx, &model.Event{
		OrgID:       org.ID,
		Type:        pb.EventType_OrgUpdated,
		Title:       "Org updated",
		ReferenceID: org.ID,
	})
	require.NoError(t, err)
	assert.Empty(t, event.Metadata)

	// TryCreateEvent writes in the background
	refID := provider.NextID()
	provider.TryCreateEvent(&model.Event{
		OrgID:       org.ID,
		Type:        pb.EventType_OrgMemberAdded,
		Title:       "Member added",
		ReferenceID: refID,
		Email:       xdb.NULLString(owner.Email),
	})
	var rows model.EventSlice
	require.Eventually(t, func() bool {
		res, err := provider.ListEvents(ctx, &query.ListEventsRequest{
			OrgID:       org.ID.UInt64(),
			ReferenceID: refID.UInt64(),
		})
		if err != nil {
			return false
		}
		rows = res.Rows
		return len(rows) > 0
	}, 5*time.Second, 20*time.Millisecond)
	require.Len(t, rows, 1)
	assert.Equal(t, pb.EventType_OrgMemberAdded, rows[0].Type)
	assert.Equal(t, owner.Email, rows[0].Email.String())
	assert.Empty(t, rows[0].Metadata)
}

func reverseEvents(events model.EventSlice) model.EventSlice {
	out := make(model.EventSlice, len(events))
	for i, event := range events {
		out[len(events)-1-i] = event
	}
	return out
}

func filterEvents(events model.EventSlice, match func(*model.Event) bool) model.EventSlice {
	var out model.EventSlice
	for _, event := range events {
		if match(event) {
			out = append(out, event)
		}
	}
	return out
}

func eventIDs(events model.EventSlice) []uint64 {
	ids := make([]uint64, len(events))
	for i, event := range events {
		ids[i] = event.ID.UInt64()
	}
	return ids
}

func requireNewestFirst(t *testing.T, events model.EventSlice) {
	t.Helper()
	for i := 0; i < len(events)-1; i++ {
		cur, next := events[i], events[i+1]
		curAt, nextAt := cur.CreatedAt.UTC(), next.CreatedAt.UTC()
		if curAt.Equal(nextAt) {
			require.Greater(t, cur.ID.UInt64(), next.ID.UInt64(), "id DESC at index %d", i)
			continue
		}
		require.True(t, curAt.After(nextAt), "created_at DESC at index %d: %s vs %s", i, curAt, nextAt)
	}
}

// Test_Event_Storable records events with the values of their columns at
// and over their limits, twice: through the provider, where the validation
// of the model refuses an event before the insert, and with the insert
// alone, which is the answer of the database. The two agree: what the model
// refuses the database refuses, or records with another value than it was
// given (metadata that is not UTF-8), and what the model accepts is recorded
// as it was given. A signing validates the issue event of a certificate with
// this model before the issuer signs. The provider differs from the insert
// alone in a title that is longer than it keeps, which it cuts.
func Test_Event_Storable(t *testing.T) {
	const notText = ": a NUL character or bytes that are not UTF-8"
	_, org := setupOwnerAndOrg(t, "Test_Event_Storable")
	p := provider.(*pgsql.Provider)
	// insert is the insert of CreateEvent without its validation and
	// without its cut of the title
	insert := func(m *model.Event) (uint64, error) {
		q, _ := query.CreateEvent()
		id := p.NextID().UInt64()
		_, err := xdb.QueryRow[model.Event](ctx, p, q,
			id,
			m.OrgID,
			m.ProjectID,
			m.Type,
			m.Title,
			m.Description,
			query.MetadataArg(m.Metadata),
			m.ReferenceID.UInt64(),
			m.Email,
			m.Source,
		)
		return id, err
	}

	for _, tc := range []struct {
		name string
		mod  func(m *model.Event)
		// err is the refusal of the model; empty when the event is recorded
		err string
		// title is the title that is recorded, when the provider cuts it
		title string
		// altered is what the insert alone records for an event that the
		// model refuses, when the database does not refuse it
		altered xdb.Metadata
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
			name:  "long title",
			mod:   func(m *model.Event) { m.Title = strings.Repeat("t", 300) },
			title: strings.Repeat("t", 254),
		},
		{
			name:  "long title that is cut in a character",
			mod:   func(m *model.Event) { m.Title = strings.Repeat("t", 253) + "é" },
			title: strings.Repeat("t", 253),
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
			name: "metadata that an encoding escapes",
			mod: func(m *model.Event) {
				m.Metadata = xdb.Metadata{
					"escaped": "a \"quoted\" \\u0000 value\n\t",
					"ünïcode": "日本語",
					"":        "",
				}
			},
		},
		{
			name: "metadata that is not UTF-8",
			mod: func(m *model.Event) {
				m.Metadata = xdb.Metadata{
					"key": "a\xffb",
				}
			},
			err: "invalid metadata" + notText,
			altered: xdb.Metadata{
				"key": "a\ufffdb",
			},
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
			m := &model.Event{
				OrgID:       org.ID,
				Type:        pb.EventType_CertificateIssued,
				Title:       "Certificate issued",
				Description: "certificate issued",
				Email:       "caller@example.com",
				Source:      "ca",
			}
			tc.mod(m)

			res, err := provider.CreateEvent(ctx, m)
			if tc.err != "" {
				require.EqualError(t, err, tc.err)
				assert.Nil(t, res)
				assert.EqualError(t, m.Validate(), tc.err, "the validation of the model is the refusal")
				id, err := insert(m)
				if tc.altered == nil {
					assert.Error(t, err, "the database refuses the event too")
					return
				}
				require.NoError(t, err)
				got, err := provider.GetEvent(ctx, id)
				require.NoError(t, err)
				assert.Equal(t, tc.altered, got.Metadata, "the database records another value")
				return
			}
			require.NoError(t, err)
			got, err := provider.GetEvent(ctx, res.ID.UInt64())
			require.NoError(t, err)
			assert.Equal(t, m.Description, got.Description)
			assert.Equal(t, m.Email, got.Email)
			assert.Equal(t, m.Source, got.Source)
			want := m.Metadata
			if len(want) == 0 {
				assert.Empty(t, got.Metadata)
			} else {
				assert.Equal(t, want, got.Metadata)
			}
			if tc.title != "" {
				assert.Equal(t, tc.title, got.Title, "the title is cut")
				return
			}
			assert.Equal(t, m.Title, got.Title)
			_, err = insert(m)
			assert.NoError(t, err, "the database records the event as it is")
		})
	}
}
