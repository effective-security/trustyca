// Package cliflags holds the flags and parsers that the `ca` commands of
// both CLIs share: `trustyca ca` (the CA of the org of the login, pb.CA)
// and `trustycactl ca` (the same operations on any org, privpb.Admin). A
// command embeds the flag groups and builds its own request from them:
//
//	type IssuerRegisterCmd struct {
//		cliflags.SubjectFlags   `embed:""`
//		cliflags.KeyFlags       `embed:""`
//		cliflags.IssuerSettings `embed:""`
//	}
//
//	req := &pb.RegisterIssuerRequest{
//		Subject: a.Subject(),
//		KeySpec: a.Spec(),
//		Config:  a.Config(),
//	}
//
// The files of a signing step are reserved before the call and written
// after it (SignedFiles.Reserve, WriteSigned), as clioutput describes.
package cliflags
