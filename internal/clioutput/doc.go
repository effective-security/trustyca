// Package clioutput is the handling of the public files both CLIs exchange
// with the people of another tier. It reserves PEM destinations before a
// CLI calls the CA: defer files.Release(&err) after Reserve, then call
// files.Write only when the RPC succeeds. ReadCRL reads the CRL another
// tier signed, in PEM or DER, for its import.
package clioutput
