// Package integration has the container integration suite of the service:
// setup.sh brings up a compose stack of its own and runs the scripts of
// tests/ in it (make docker-citest, README.md).
//
// The Go tests of the package run setup.sh over stubs of docker and hsm-tool,
// for what it must refuse to replace: the stack and the SoftHSM token of the
// development stack, and a token that the suite did not make.
package integration
