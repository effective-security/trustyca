package pbconv

import (
	"encoding/base64"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/x/configloader"
	"github.com/effective-security/xpki/v2/authority"
)

// base64ValuePrefix marks the base64 form of the DER value of an extension
// (csr.X509Extension.Value)
const base64ValuePrefix = "base64:"

// ProfileFileExtensions are the extensions of the profile files of a
// directory of profiles
var ProfileFileExtensions = []string{".yaml", ".yml"}

// LoadProfile reads a profile definition from a file in the YAML shape of
// the profiles of a ca-config file (authority.CertProfile), under the label,
// or the file name without its extension when the label is empty. An
// extension the file gives as typed content is encoded: a definition
// carries the DER value only. The definition is validated as the authority
// will sign with it.
func LoadProfile(file, label string) (*pb.CertProfile, error) {
	if label == "" {
		base := filepath.Base(file)
		label = strings.TrimSuffix(base, filepath.Ext(base))
	}
	var profile authority.CertProfile
	err := configloader.Unmarshal(file, &profile)
	if err != nil {
		return nil, errors.WithMessagef(err, "unable to read profile %s", label)
	}
	for i := range profile.Extensions {
		ext := &profile.Extensions[i]
		if ext.Content == nil {
			continue
		}
		der, err := ext.GetValue()
		if err != nil {
			return nil, errors.WithMessagef(err, "profile %s", label)
		}
		ext.Value = base64ValuePrefix + base64.StdEncoding.EncodeToString(der)
		ext.Content = nil
	}
	def := ProfileToPb(label, &profile)
	if _, err := ProfileFromPb(def); err != nil {
		return nil, errors.WithMessagef(err, "profile %s", label)
	}
	return def, nil
}

// LoadProfiles reads the profile files of a directory, one profile per file
// named after its label, in file name order
func LoadProfiles(dir string) ([]*pb.CertProfile, error) {
	var files []string
	for _, ext := range ProfileFileExtensions {
		matches, err := filepath.Glob(filepath.Join(dir, "*"+ext))
		if err != nil {
			return nil, errors.WithMessagef(err, "unable to list the profiles of %s", dir)
		}
		files = append(files, matches...)
	}
	if len(files) == 0 {
		return nil, errors.Errorf("no profile files in %s", dir)
	}
	slices.Sort(files)
	res := make([]*pb.CertProfile, 0, len(files))
	for _, file := range files {
		def, err := LoadProfile(file, "")
		if err != nil {
			return nil, err
		}
		res = append(res, def)
	}
	return res, nil
}
