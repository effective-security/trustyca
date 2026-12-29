package config

import (
	"io/fs"
	"slices"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/x/configloader"
	"github.com/effective-security/xpki/v2/jwt/oauth2client"
)

// oauth2ClientsSetting is the name of the setting of Auth.OAuth2Clients
const oauth2ClientsSetting = "auth.oauth2_clients"

// NormalEmail returns the one form in which the service compares an email
// address or the domain of one: in lower case, without the white space around
// it. A login by email takes its address to it. The addresses of tokens, users
// and invitations are in lower case; one that comes from an identity provider
// is not trimmed.
func NormalEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// ProviderIDs returns the provider IDs that a client of auth.oauth2_clients
// can have, sorted: the names of the identity providers of the API (pb.IDP)
// in lower case, which is how a login names its provider and how the service
// finds the client of one.
func ProviderIDs() []string {
	ids := make([]string, 0, len(pb.IDP_Enum_name))
	for value, name := range pb.IDP_Enum_name {
		if pb.IDP_Enum(value) != pb.IDP_Undefined {
			ids = append(ids, strings.ToLower(name))
		}
	}
	slices.Sort(ids)
	return ids
}

// loadOAuth2Config reads the file of the OAuth2 clients as
// oauth2client.LoadConfig does, with one difference: a file that a value of
// it names with file:// is read by ReadValueFile, which does not wait for a
// pipe. The caller checked the file itself (CheckFile).
func loadOAuth2Config(file string) (*oauth2client.Config, error) {
	cfg := new(oauth2client.Config)
	if file == "" {
		return cfg, nil
	}
	values := &configloader.Expander{
		SecretProvider: configloader.SecretProviderInstance,
		ReadFile:       ReadValueFile,
	}
	err := values.UnmarshalAndExpand(file, cfg)
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

// LoadOAuth2Clients returns the clients of the file of Auth.OAuth2Clients,
// with their emails and domains in the form of NormalEmail, however the file
// writes them: oauth2client.Provider compares them exactly with the address of
// a login. Two enabled clients that list one entry, in whatever spelling, are an
// error, and so is a client, enabled or not, whose provider_id is not one of
// ProviderIDs. An empty file name has no clients, and a name that cannot be a path
// is refused before it is read (CheckPath), as is a file that is a pipe or a
// device or longer than MaxFile (CheckFile). The error of a file that cannot
// be read has the setting and the cause without the name (UnreadPathError):
// the file has the secrets of the clients, and one written where its name
// belongs can be one line.
func LoadOAuth2Clients(file string) (*oauth2client.Config, error) {
	err := CheckPath(oauth2ClientsSetting, file)
	if err != nil {
		return nil, err
	}
	err = CheckFile(PathSetting{
		Name: oauth2ClientsSetting,
		Path: file,
	}, MaxFile)
	if err != nil {
		return nil, err
	}
	cfg, err := loadOAuth2Config(file)
	if err != nil {
		var perr *fs.PathError
		if errors.As(err, &perr) && perr.Path == file {
			return nil, UnreadPathError([]PathSetting{
				{
					Name: oauth2ClientsSetting,
					Path: file,
				},
			}, err)
		}
		return nil, errors.WithMessage(err, oauth2ClientsSetting)
	}
	emails := map[string]*oauth2client.ClientConfig{}
	domains := map[string]*oauth2client.ClientConfig{}
	ids := ProviderIDs()
	for i, client := range cfg.Clients {
		if client == nil {
			return nil, errors.Errorf("auth.oauth2_clients: client %d is empty", i)
		}
		if !slices.Contains(ids, client.ProviderID) {
			return nil, errors.Errorf("auth.oauth2_clients: client %d: provider_id %q is not one of %s",
				i, client.ProviderID, strings.Join(ids, ", "))
		}
		for _, list := range []struct {
			kind    string
			entries []string
			owners  map[string]*oauth2client.ClientConfig
		}{
			{"email", client.Emails, emails},
			{"domain", client.Domains, domains},
		} {
			for j, entry := range list.entries {
				entry = NormalEmail(entry)
				list.entries[j] = entry
				if client.Disabled {
					continue
				}
				if owner := list.owners[entry]; owner != nil && owner != client {
					return nil, errors.Errorf("auth.oauth2_clients: %s %q is listed by the clients %q and %q: list it in one client",
						list.kind, entry, owner.ProviderID, client.ProviderID)
				}
				list.owners[entry] = client
			}
		}
	}
	return cfg, nil
}
