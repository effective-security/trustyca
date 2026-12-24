package auth

import (
	"context"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/jwt/dpop"
)

// maxLoginProofs is how many unexpired login proofs a listener with the auth
// service records. A login needs no session, so without a limit anyone could
// fill the cache that the deployment shares. A proof is kept for about 16
// minutes at most.
const maxLoginProofs = 10000

// errLoginReplayUnavailable is what errors.Is reports for a login proof that
// could not be recorded, because the store failed or the limit is reached: the
// login is refused, but the proof is not to blame
var errLoginReplayUnavailable = errors.New("unable to record the login proof")

// loginReplay is the replay cache of the login endpoint: the store that the
// listeners of every instance share, behind a limit of this service: each
// listener with the auth service has its own.
// The proofs of authenticated requests do not have the limit: a listener
// records one only with a valid access token.
type loginReplay struct {
	// admitted has the proofs that this service recorded and that have not
	// expired. It never drops one to make room.
	admitted *dpop.MemoryReplayCache
	shared   dpop.ReplayCache
}

func newLoginReplay(store dpop.ReplayStore, limit int) (dpop.ReplayCache, error) {
	shared, err := dpop.NewSharedReplayCache(store, dpop.SharedReplayCacheConfig{})
	if err != nil {
		return nil, err
	}
	return &loginReplay{
		admitted: dpop.NewMemoryReplayCache(limit),
		shared:   shared,
	}, nil
}

// Add implements dpop.ReplayCache. The limit is checked before the shared
// store is written, since it is what bounds that store. A proof counts until
// the shared store drops it, also when the store returned an error, since it
// may have recorded the proof: such a proof is spent, and the client logs in
// with another one.
func (c *loginReplay) Add(ctx context.Context, key string, expiresAt time.Time) error {
	err := c.admitted.Add(ctx, key, expiresAt.Add(dpop.DefaultReplayClockSkew))
	if err == nil {
		err = c.shared.Add(ctx, key, expiresAt)
	}
	if err != nil && !errors.Is(err, dpop.ErrReplay) {
		return errors.Mark(err, errLoginReplayUnavailable)
	}
	return err
}
