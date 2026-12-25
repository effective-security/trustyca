package ca

import (
	"context"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/internal/events"
	"github.com/effective-security/xlog"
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
)

// KeyProviderCheckStore lists the key providers whose role is checked again
// and stores the results
type KeyProviderCheckStore interface {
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
// in a provider whose role is open (Keys.Provider); the issuers it has keep
// signing, and the key provider stays Active. A check that got no answer
// about the role, such as a timeout or a failure of the identity of the
// process, is logged and changes nothing.
//
// It is safe for concurrent use, also by several instances: of the checks of
// one row at the same time, one is stored.
type KeyProviderChecker struct {
	store  KeyProviderCheckStore
	orgs   *OrgKeyProviders
	source string
}

// NewKeyProviderChecker returns a checker of the key providers of the orgs,
// nil when the process has none; source names the component in the events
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
	Open int
	// Denied is the number of roles that cannot be assumed
	Denied int
	// Failed is the number of checks without an answer or whose result was
	// not stored; each is logged
	Failed int
}

// CheckAll checks the role of every Active key provider, one at a time. A
// deployment that takes no role of an org (ca.org_key_providers is off, or
// has no AWS principal) checks none: no org can name the role of another one
// there, and no new issuer gets its key in a role of before (checkNewIssuer). The error is a failure to
// list the key providers or the end of the context; what was checked before
// it is in the result.
func (c *KeyProviderChecker) CheckAll(ctx context.Context) (*KeyProviderCheckResult, error) {
	res := &KeyProviderCheckResult{}
	if c.orgs.CheckEnabled() != nil || !c.orgs.takesRoles() {
		return res, nil
	}
	req := &query.ListRoleKeyProvidersRequest{
		Limit: checkPageSize,
	}
	for {
		page, err := c.store.ListRoleKeyProviders(ctx, req)
		if err != nil {
			return res, errors.WithMessage(err, "unable to list the key providers to check")
		}
		for _, row := range page.Rows {
			c.check(ctx, row, res)
			err = ctx.Err()
			if err != nil {
				return res, errors.WithMessage(err, "the check of the key providers was stopped")
			}
		}
		if !page.HasNextPage {
			return res, nil
		}
		req.Cursor, err = query.ParseCursor(page.Cursor)
		if err != nil {
			return res, errors.WithMessage(err, "unable to list the key providers to check")
		}
	}
}

// check checks the role of one key provider, stores the result and counts it
func (c *KeyProviderChecker) check(ctx context.Context, row *model.KeyProvider, res *KeyProviderCheckResult) {
	failed := func(err error) {
		res.Failed++
		logger.ContextKV(ctx, xlog.WARNING,
			"reason", "key_provider_check",
			"key_provider_id", idString(row.ID),
			"org_id", idString(row.OrgID),
			"err", err.Error())
	}
	result, cause := c.orgs.recheckRole(ctx, row)
	if result == pb.KeyProviderCheck_Unknown {
		failed(cause)
		return
	}
	recordCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordTimeout)
	defer cancel()
	stored, err := c.store.SetKeyProviderCheck(recordCtx, &query.SetKeyProviderCheckRequest{
		ID:            row.ID.UInt64(),
		OrgID:         row.OrgID.UInt64(),
		Version:       row.UpdatedAt.UTC(),
		LastCheckedAt: row.CheckedAt,
		Result:        result,
	}, c.event(row, result))
	if err != nil {
		failed(err)
		return
	}
	if !stored {
		// verified or deleted since the list, or checked by another instance
		return
	}
	switch result {
	case pb.KeyProviderCheck_Open:
		res.Open++
	case pb.KeyProviderCheck_Denied:
		res.Denied++
	default:
		res.Passed++
	}
	if result == row.RoleCheck || cause == nil {
		return
	}
	logger.ContextKV(ctx, xlog.WARNING,
		"status", "key_provider_check_failed",
		"key_provider_id", idString(row.ID),
		"org_id", idString(row.OrgID),
		"key_provider", row.Name,
		"result", result.String(),
		"err", cause.Error())
}

// takesRoles says whether the deployment takes, and checks, the roles of orgs
func (o *OrgKeyProviders) takesRoles() bool {
	return o.cfg.AWSPrincipal != ""
}

// checkNewIssuer refuses an Active key provider for the key of a new issuer
// when its role was found open (ErrKeyProviderOpen), or when the deployment
// takes no role any more (ErrKeyProviderRoleOff): the role was verified
// before, and nothing would find it open
func (o *OrgKeyProviders) checkNewIssuer(row *model.KeyProvider) error {
	if row.RoleCheck == pb.KeyProviderCheck_Open {
		return errors.WithMessage(ErrKeyProviderOpen, row.Name)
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
		detail = "the role is assumed without its external ID, and no new issuer gets a key there: " +
			"require the external ID in the trust policy of the role, then verify the key provider"
	case pb.KeyProviderCheck_Denied:
		// a loaded provider signs with the credentials it has until they expire
		detail = "the service could not assume the role. The issuers that have their keys there " +
			"may fail to sign when its credentials are renewed: check the role and its trust policy"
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
