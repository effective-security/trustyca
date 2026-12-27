package service

import (
	"net/http"
	"net/url"

	"github.com/effective-security/porto/gserver"
	"github.com/effective-security/porto/xhttp/header"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/trustyca/server/service/admin"
	"github.com/effective-security/trustyca/server/service/aia"
	"github.com/effective-security/trustyca/server/service/auth"
	"github.com/effective-security/trustyca/server/service/backend"
	"github.com/effective-security/trustyca/server/service/ca"
	"github.com/effective-security/trustyca/server/service/cis"
	"github.com/effective-security/trustyca/server/service/orgs"
	"github.com/effective-security/trustyca/server/service/status"
	"github.com/effective-security/trustyca/server/service/ui"
)

// Factories provides map of gserver.ServiceFactory by the name of a service
// in the configuration of a listener. A factory does nothing but return the
// function that the container invokes with the dependencies of the service,
// and it does not use its server before that function is called: a dry run
// of the app calls the factory, with a server that is not started, for the
// parameters of that function, which it does not call.
var Factories = map[string]gserver.ServiceFactory{
	admin.ServiceName:   admin.Factory,
	aia.ServiceName:     aia.Factory,
	auth.ServiceName:    auth.Factory,
	ca.ServiceName:      ca.Factory,
	backend.ServiceName: backend.Factory,
	cis.ServiceName:     cis.Factory,
	orgs.ServiceName:    orgs.Factory,
	status.ServiceName:  status.Factory,
	ui.ServiceName:      ui.Factory,
}

// Checks has, by the name of a service of Factories, the check of the settings
// that the function of its factory refuses itself. A dry run of the app calls
// it in the place of that function, after the container built what the
// function takes; the function runs the same check when it is called. The
// functions of the other services refuse no setting.
var Checks = map[string]func(cfg *config.Configuration) error{
	aia.ServiceName: aia.CheckConfig,
}

// GetPublicServerURL returns complete server URL for given relative end-point
func GetPublicServerURL(r *http.Request, relativeEndpoint string) *url.URL {
	proto := r.URL.Scheme

	// Allow upstream proxies  to specify the forwarded protocol. Allow this value
	// to override our own guess.
	if specifiedProto := r.Header.Get(header.XForwardedProto); specifiedProto != "" {
		proto = specifiedProto
	}

	host := r.URL.Host
	if host == "" {
		host = r.Host
	}
	if proto == "" {
		proto = "https"
	}

	return &url.URL{
		Scheme: proto,
		Host:   host,
		Path:   relativeEndpoint,
	}
}
