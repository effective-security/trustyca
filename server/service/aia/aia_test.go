package aia_test

import (
	"math"
	"testing"

	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/trustyca/mocks/mocktrustycadb"
	"github.com/effective-security/trustyca/server/service/aia"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestFactory(t *testing.T) {
	t.Parallel()
	assert.Panics(t, func() {
		aia.Factory(nil)
	})
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	cadb := mocktrustycadb.NewMockCaReadonlyDb(ctrl)
	_, err := aia.New(nil, cadb, nil)
	assert.EqualError(t, err, "aia.New: invalid parameter")
	assert.EqualError(t, aia.CheckConfig(nil), "aia.CheckConfig: invalid parameter")
	_, err = aia.New(&config.Configuration{}, nil, nil)
	assert.EqualError(t, err, "aia.New: invalid parameter")
	_, err = aia.New(&config.Configuration{AIA: config.AIA{OcspCacheSize: -1}}, cadb, nil)
	assert.EqualError(t, err, "aia.ocsp_cache_size: unable to create the OCSP cache: must provide a positive size")
	for size, exp := range map[int]string{
		math.MinInt: err.Error(),
		-1:          err.Error(),
		0:           "",
		1:           "",
		math.MaxInt: "",
	} {
		// the check of a dry run and the constructor
		cfg := &config.Configuration{AIA: config.AIA{OcspCacheSize: size}}
		_, built := aia.New(cfg, cadb, nil)
		for _, err := range []error{aia.CheckConfig(cfg), built} {
			if exp == "" {
				assert.NoError(t, err, size)
			} else {
				assert.EqualError(t, err, exp, size)
			}
		}
	}
	svc, err := aia.New(&config.Configuration{}, cadb, nil)
	require.NoError(t, err)
	assert.Equal(t, aia.ServiceName, svc.Name())
	assert.True(t, svc.IsReady())
	svc.Close()
}
