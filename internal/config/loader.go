package config

import (
	"cmp"
	"os"
	"path/filepath"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/x/configloader"
	"github.com/effective-security/x/netutil"
	"github.com/effective-security/xlog"
)

var logger = xlog.NewPackageLogger("github.com/effective-security/trustyca", "config")

const (
	// ConfigFileName is default name for the configuration file
	ConfigFileName = "trustyca-config.yaml"
)

// The files that the loader reads, as the errors of configReader name them: they are no settings of the configuration
const (
	configFileSetting     = "configuration file"
	configOverrideSetting = "configuration override"
	configHostmapSetting  = "configuration hostmap"
	// the override that the hostmap names for the host
	configHostOverrideSetting = configHostmapSetting + ": override of the host"
	// hostmapSuffix is what configloader adds to the name of the
	// configuration file for the name of its hostmap
	hostmapSuffix = ".hostmap"
)

// DefaultFactory returns default configuration factory
func DefaultFactory() (*configloader.Factory, error) {
	var err error

	nodeInfo, err := netutil.NewNodeInfo(nil)
	if err != nil {
		return nil, err
	}

	cwd, _ := filepath.Abs(filepath.Dir(os.Args[0]))
	// try the list of allowed locations to find the config file
	searchDirs := []string{
		cwd,
		filepath.Dir(cwd) + "/etc/dev", // $PWD/etc/dev for running locally on dev machine
		"/opt/trustyca/etc/prod",
		"/opt/trustyca/etc/stage",
		"/opt/trustyca/etc/dev", // for CI test or stage the etc/dev must be after etc/prod
		"/trustyca/etc",         // in Kube
	}

	logger.KV(xlog.INFO, "searchDirs", searchDirs)

	return configloader.NewFactory(nodeInfo, searchDirs, "TRUSTYCA_")
}

// Load will load the configuration from the named config file,
// apply any overrides, and resolve relative directory locations.
func Load(configFile string) (*Configuration, error) {
	config := new(Configuration)
	err := LoadForHostName(configFile, "", config)
	if err != nil {
		return nil, err
	}
	return config, nil
}

// LoadForHostName will load the configuration from the named config file for specified host name,
// apply any overrides, and resolve relative directory locations.
// The files are checked as they are read (configReader), and a file that a
// value names with file:// is read by ReadValueFile.
func LoadForHostName(configFile, hostnameOverride string, config any) error {
	f, err := DefaultFactory()
	if err != nil {
		return err
	}
	f.WithConfigReader(configReader(f, configFile, "")).WithFileReader(ReadValueFile)
	_, err = f.LoadForHostName(configFile, hostnameOverride, config)
	if err != nil {
		return err
	}
	return nil
}

// LoadWithOverride will load the configuration from the named config
// and optional override file. The files are checked as they are read
// (configReader), and a file that a value names with file:// is read by
// ReadValueFile: a start and a dry run wait for no pipe, and read no file
// that does not end.
func LoadWithOverride(configFile, configOverride string, config any, sc configloader.SecretProvider) error {
	logger.KV(xlog.INFO, "cfg", configFile, "override", configOverride)
	f, err := DefaultFactory()
	if err != nil {
		return err
	}
	f.WithConfigReader(configReader(f, configFile, configOverride)).WithFileReader(ReadValueFile)
	if configOverride != "" {
		f.WithOverride(configOverride)
	}
	if sc != nil {
		f.WithSecretProvider(sc)
	}

	_, err = f.LoadForHostName(configFile, "", config)
	if err != nil {
		return errors.WithMessagef(err, "failed to load configuration")
	}
	return nil
}

// configReader returns the reader of the files of the configuration for the
// factory: the configuration file, its hostmap, the override that the hostmap
// names for the host, and the override of the caller. Each is opened once and
// what was opened is checked (ReadFile, with MaxFile). An error has the name
// that the file has here: the files are found as the factory finds them, and
// one that the factory does not find is not read.
func configReader(f *configloader.Factory, configFile, override string) configloader.FileReader {
	names := make(map[string]string)
	if override != "" {
		file, _, err := f.ResolveConfigFile(override)
		if err == nil {
			names[file] = configOverrideSetting
		}
	}
	if configFile != "" {
		file, _, err := f.ResolveConfigFile(configFile)
		if err == nil {
			names[file] = configFileSetting
			names[file+hostmapSuffix] = configHostmapSetting
		}
	}
	return func(file string) ([]byte, error) {
		return ReadFile(PathSetting{
			Name: cmp.Or(names[file], configHostOverrideSetting),
			Path: file,
		}, MaxFile)
	}
}
