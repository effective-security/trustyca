package ca

import (
	"context"
	"sync"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/internal/events"
	"github.com/effective-security/xlog"
	"golang.org/x/sync/errgroup"
)

const (
	// checkPageSize is the number of key providers read per query when their
	// roles are checked
	checkPageSize = 100
	// checkTimeout bounds the check of one role: three requests to the STS
	checkTimeout = 20 * time.Second
	// recordTimeout bounds the storing of a result, which does not end with
	// the run: the answer of the cloud is there already
	recordTimeout = 10 * time.Second
	// checkWorkers is the number of roles that a run checks at once
	checkWorkers = 8
	// runTimeout is how long a run starts checks; the ones it started end in
	// their own time
	runTimeout = 10 * time.Minute
	// checkAttempts bounds the checks of one role in a run, when other
	// instances store another result in the meantime
	checkAttempts = 3
)

// KeyProviderCheckStore lists the key providers whose role is checked again
// and stores the results
type KeyProviderCheckStore interface {
	KeyProviderStore
	// ListRoleKeyProviders lists the Active key providers of every org whose
	// credentials are a role
	ListRoleKeyProviders(ctx context.Context, req *query.ListRoleKeyProvidersRequest) (*model.KeyProviderResult, error)
	// SetKeyProviderCheck stores a result with the event for the org, which
	// can be nil; false when the row is not the one that was checked any more
	SetKeyProviderCheck(ctx context.Context, req *query.SetKeyProviderCheckRequest, evt *model.Event) (bool, error)
}

// KeyProviderChecker repeats the check of Verify that the role of a key
// provider of an org is assumed with its external ID and with no other: the
// org can change the trust policy at any time, and AWS ignores an external ID
// that the policy does not ask for, so that another org that names the role
// would get the keys. The key_provider_check task runs it.
//
// The result is stored with the key provider. An org hears of a change only:
// a KeyProviderCheckFailed event when the role is found open or denied, and a
// KeyProviderCheckPassed one when it passes again. No new issuer gets its key
// in a provider whose role is open or denied (Keys.Provider); the issuers it
// has keep signing, and the key provider stays Active. A check that got no answer
// about the role, such as a timeout or a failure of the identity of the
// process, is logged and changes nothing.
//
// It is safe for concurrent use, also by several instances: of the checks of
// one row at the same time, one is stored, and a check with another result
// than the stored one asks again.
type KeyProviderChecker struct {
	store  KeyProviderCheckStore
	orgs   *OrgKeyProviders
	source string

	lock sync.Mutex
	// next is where the next run starts: after the last key provider of a run
	// that ended before every role was checked, else at the first one
	next query.Cursor
}

// NewKeyProviderChecker returns a checker of the key providers of the orgs;
// source names the component in the events. orgs is nil when the process has
// no key providers of orgs: CheckAll checks nothing then.
func NewKeyProviderChecker(store KeyProviderCheckStore, orgs *OrgKeyProviders, source string) *KeyProviderChecker {
	return &KeyProviderChecker{
		store:  store,
		orgs:   orgs,
		source: source,
	}
}

// KeyProviderCheckResult counts the outcome of a run
type KeyProviderCheckResult struct {
	// Passed is the number of roles that passed the check
	Passed int
	// Open is the number of roles that are assumed without their external ID
	// or with another one
	Open int
	// Denied is the number of roles that cannot be assumed
	Denied int
	// Failed is the number of checks without an answer or whose result was
	// not stored; each is logged
	Failed int
	// Incomplete says that the run ended before the check of every role was
	// started. The next run starts with the ones that are left.
	Incomplete bool
}

// CheckAll checks the role of every Active key provider, checkWorkers at a
// time. A run starts checks for runTimeout: when the cloud does not answer, the
// result is Incomplete, and the next run of this checker goes on after the last
// role of this one, so that each one gets its turn. A deployment that takes no
// role of an org (ca.org_key_providers is off, or has no AWS principal) checks
// none: no org can name the role of another one there, and no new issuer gets
// its key in a role of before (CheckNewIssuer). The error is a failure to list
// the key providers or the end of the context; what was checked before it is in
// the result.
func (c *KeyProviderChecker) CheckAll(ctx context.Context) (*KeyProviderCheckResult, error) {
	if c.orgs.CheckEnabled() != nil || !c.orgs.takesRoles() {
		return &KeyProviderCheckResult{}, nil
	}
	c.lock.Lock()
	start := c.next
	c.lock.Unlock()

	run := &checkRun{
		checker: c,
		until:   time.Now().Add(runTimeout),
		last:    start,
	}
	run.workers.SetLimit(checkWorkers)
	done, err := run.scan(ctx, start, 0)
	if done && err == nil && start.LastID() != 0 {
		// the ones before the start, with the one the last run ended with
		done, err = run.scan(ctx, query.Cursor{}, start.LastID())
	}
	_ = run.workers.Wait() // a check returns no error, it counts it

	next := run.last
	if done && err == nil {
		next = query.Cursor{}
	}
	c.lock.Lock()
	c.next = next
	c.lock.Unlock()
	run.res.Incomplete = !done
	return &run.res, err
}

// checkRun is one run of a KeyProviderChecker
type checkRun struct {
	checker *KeyProviderChecker
	// until is when the run starts no more checks
	until time.Time
	// last is the position of the last key provider whose check was started
	last    query.Cursor
	workers errgroup.Group

	// lock guards res while the workers run
	lock sync.Mutex
	res  KeyProviderCheckResult
}

// scan starts the checks of the key providers after a position, newest first,
// down to the one with the ID, or to the last one when it is zero. It returns
// false when it stopped before the end.
func (r *checkRun) scan(ctx context.Context, from query.Cursor, downTo uint64) (bool, error) {
	req := &query.ListRoleKeyProvidersRequest{
		Limit:  checkPageSize,
		Cursor: from,
	}
	for {
		page, err := r.checker.store.ListRoleKeyProviders(ctx, req)
		if err != nil {
			return false, errors.WithMessage(err, "unable to list the key providers to check")
		}
		for _, row := range page.Rows {
			if row.ID.UInt64() < downTo {
				return true, nil
			}
			err = ctx.Err()
			if err != nil {
				return false, errors.WithMessage(err, "the check of the key providers was stopped")
			}
			if !time.Now().Before(r.until) {
				return false, nil
			}
			r.last, err = query.ParseCursor(query.EncodeCursor(row.ID))
			if err != nil {
				return false, errors.WithMessage(err, "unable to list the key providers to check")
			}
			r.workers.Go(func() error {
				r.count(r.checker.check(ctx, row))
				return nil
			})
		}
		if !page.HasNextPage {
			return true, nil
		}
		req.Cursor, err = query.ParseCursor(page.Cursor)
		if err != nil {
			return false, errors.WithMessage(err, "unable to list the key providers to check")
		}
	}
}

// count adds the outcome of a check to the result of the run
func (r *checkRun) count(result pb.KeyProviderCheck_Enum, err error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	switch {
	case err != nil:
		r.res.Failed++
	case result == pb.KeyProviderCheck_Open:
		r.res.Open++
	case result == pb.KeyProviderCheck_Denied:
		r.res.Denied++
	case result == pb.KeyProviderCheck_Passed:
		r.res.Passed++
	}
}

// check checks the role of one key provider and stores the result, which it
// returns. It is Unknown without an error when there is nothing to store: the
// key provider was verified or deleted since the list, or another instance
// stored the same result. An error is logged.
func (c *KeyProviderChecker) check(ctx context.Context, row *model.KeyProvider) (pb.KeyProviderCheck_Enum, error) {
	result, err := c.checkRow(ctx, row)
	if err != nil {
		logger.ContextKV(ctx, xlog.WARNING,
			"reason", "key_provider_check",
			"key_provider_id", idString(row.ID),
			"org_id", idString(row.OrgID),
			"err", err.Error())
	}
	return result, err
}

// checkRow is check without the log of the error. An instance that asked the
// cloud earlier can store its result first: a result that is another one is not
// dropped for it, since it can be the later one, and the role is asked for
// again.
func (c *KeyProviderChecker) checkRow(ctx context.Context, row *model.KeyProvider) (pb.KeyProviderCheck_Enum, error) {
	for range checkAttempts {
		result, cause := c.orgs.recheckRole(ctx, row)
		if result == pb.KeyProviderCheck_Unknown {
			return result, cause
		}
		current, err := c.record(ctx, row, result)
		if err != nil {
			return pb.KeyProviderCheck_Unknown, err
		}
		if current == nil {
			if result != row.RoleCheck && cause != nil {
				logger.ContextKV(ctx, xlog.WARNING,
					"status", "key_provider_check_failed",
					"key_provider_id", idString(row.ID),
					"org_id", idString(row.OrgID),
					"key_provider", row.Name,
					"result", result.String(),
					"err", cause.Error())
			}
			return result, nil
		}
		if current.Status != pb.KeyProviderStatus_Active ||
			!current.UpdatedAt.UTC().Equal(row.UpdatedAt.UTC()) ||
			current.RoleCheck == result {
			return pb.KeyProviderCheck_Unknown, nil
		}
		row = current
	}
	return pb.KeyProviderCheck_Unknown, errors.New("other instances store other results of the check")
}

// record stores the result of the check of the row. It returns nil when it is
// stored, else the row that is there now: one without a status when the key
// provider was deleted.
func (c *KeyProviderChecker) record(ctx context.Context, row *model.KeyProvider, result pb.KeyProviderCheck_Enum) (*model.KeyProvider, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordTimeout)
	defer cancel()
	id, orgID := row.ID.UInt64(), row.OrgID.UInt64()
	stored, err := c.store.SetKeyProviderCheck(ctx, &query.SetKeyProviderCheckRequest{
		ID:            id,
		OrgID:         orgID,
		Version:       row.UpdatedAt.UTC(),
		LastCheckedAt: row.CheckedAt,
		Result:        result,
	}, c.event(row, result))
	if err != nil || stored {
		return nil, err
	}
	current, err := c.store.GetKeyProvider(ctx, orgID, id)
	if db.IsNotFound(err) {
		return &model.KeyProvider{}, nil
	}
	if err != nil {
		return nil, errors.WithMessage(err, "unable to read the key provider again")
	}
	return current, nil
}

// takesRoles says whether the deployment takes, and checks, the roles of orgs
func (o *OrgKeyProviders) takesRoles() bool {
	return o != nil && o.cfg.AWSPrincipal != ""
}

// CheckNewIssuer refuses an Active key provider for the key of a new issuer
// when the last check of its role did not pass: it is open (ErrKeyProviderOpen)
// or denied (ErrKeyProviderDenied), which does not show that it is denied to
// others too, while a loaded provider can still make keys. It also refuses a
// role when the deployment takes none any more (ErrKeyProviderRoleOff): it was
// verified before, and nothing would find it open.
func (o *OrgKeyProviders) CheckNewIssuer(row *model.KeyProvider) error {
	switch row.RoleCheck {
	case pb.KeyProviderCheck_Open:
		return errors.WithMessage(ErrKeyProviderOpen, row.Name)
	case pb.KeyProviderCheck_Denied:
		return errors.WithMessage(ErrKeyProviderDenied, row.Name)
	}
	if o.takesRoles() {
		return nil
	}
	cfg, err := row.GetConfig()
	if err != nil {
		return err
	}
	if cfg.RoleARN != "" {
		return errors.WithMessage(ErrKeyProviderRoleOff, row.Name)
	}
	return nil
}

// recheckRole checks the role of the row; Unknown comes with the reason
func (o *OrgKeyProviders) recheckRole(ctx context.Context, row *model.KeyProvider) (pb.KeyProviderCheck_Enum, error) {
	creds, err := o.credentials(ctx, row)
	if err != nil {
		return pb.KeyProviderCheck_Unknown, err
	}
	if creds.AWS == nil || creds.AWS.RoleARN == "" {
		return pb.KeyProviderCheck_Unknown, errors.New("the credentials are not a role")
	}
	cfg, err := o.tokenConfig(row)
	if err != nil {
		return pb.KeyProviderCheck_Unknown, err
	}
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	return o.checkRole(ctx, cfg, creds.AWS)
}

// event returns the event that tells the org of the result, or nil when it is
// no news: the same as the last one, or the first pass since the verification
func (c *KeyProviderChecker) event(row *model.KeyProvider, result pb.KeyProviderCheck_Enum) *model.Event {
	if result == row.RoleCheck {
		return nil
	}
	typ, title := pb.EventType_KeyProviderCheckFailed, "Key provider failed the check of its role"
	var detail string
	switch result {
	case pb.KeyProviderCheck_Open:
		detail = "the role does not require its exact external ID, and no new issuer gets a key there: " +
			"require the external ID in the trust policy of the role, then verify the key provider"
	case pb.KeyProviderCheck_Denied:
		// a loaded provider signs with the credentials it has until they expire
		detail = "the service could not assume the role, and no new issuer gets a key there. " +
			"The issuers that have their keys there may fail to sign when its credentials are renewed: " +
			"check the role and its trust policy, then verify the key provider"
	default:
		if row.RoleCheck == pb.KeyProviderCheck_Unknown {
			return nil
		}
		typ, title = pb.EventType_KeyProviderCheckPassed, "Key provider passed the check of its role"
		detail = "the role is assumed with its external ID only"
	}
	// no caller identity: the task acts for no user
	return events.New(context.Background(), c.source, typ, title).
		Org(row.OrgID).
		Reference(row.ID).
		Description("key provider %q: %s", row.Name, detail).
		Model()
}
