// Package keyprovidercheck is the key_provider_check task: on every run it
// repeats the check that the role of each key provider of an org is assumed
// with its external ID and with no other (core.KeyProviderChecker), since the
// org can change the trust policy of the role after it was verified. The
// result is stored with the key provider, the org is told of a change by a
// KeyProviderCheckFailed or a KeyProviderCheckPassed event, and no new issuer
// gets a key in a provider whose role is open or denied. A run is bounded: when
// the cloud does not answer, the next one goes on where it ended. It does
// nothing when ca.org_key_providers is off or has no aws_principal: no org has
// a role then.
//
// The check is made with the identity of the process, which has to be the one
// that signs (ca.org_key_providers.aws_principal): run the task where the
// backend service runs. The task runs at once when scheduled, then on its
// schedule; several instances can run it.
//
//	tasks:
//	  - name: key_provider_check
//	    schedule: "every 1 hour"
package keyprovidercheck
