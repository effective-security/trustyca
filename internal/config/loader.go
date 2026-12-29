package config

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/x/configloader"
	"github.com/effective-security/x/netutil"
	"github.com/effective-security/xlog"
	"gopkg.in/yaml.v3"
)

var logger = xlog.NewPackageLogger("github.com/effective-security/trustyca", "config")

const (
	// ConfigFileName is default name for the configuration file
	ConfigFileName = "trustyca-config.yaml"
)

// The files that the loader reads by their names, as the errors of
// checkConfigFiles name them: they are no settings of the configuration
const (
	configFileSetting     = "configuration file"
	configOverrideSetting = "configuration override"
	configHostmapSetting  = "configuration hostmap"
	// with the host of the override
	configHostOverrideSetting = configHostmapSetting + ": override of %s"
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
// The files are checked before they are read (checkConfigFiles), and a file
// that a value names with file:// is read by ReadValueFile.
func LoadForHostName(configFile, hostnameOverride string, config any) error {
	f, err := DefaultFactory()
	if err != nil {
		return err
	}
	err = checkConfigFiles(f, configFile, "")
	if err != nil {
		return err
	}
	f.WithFileReader(ReadValueFile)
	_, err = f.LoadForHostName(configFile, hostnameOverride, config)
	if err != nil {
		return err
	}
	return nil
}

// LoadWithOverride will load the configuration from the named config
// and optional override file. The files are checked before they are read
// (checkConfigFiles), and a file that a value names with file:// is read by
// ReadValueFile: a start and a dry run wait for no pipe, and read no file
// that does not end.
func LoadWithOverride(configFile, configOverride string, config any, sc configloader.SecretProvider) error {
	logger.KV(xlog.INFO, "cfg", configFile, "override", configOverride)
	f, err := DefaultFactory()
	if err != nil {
		return err
	}
	err = checkConfigFiles(f, configFile, configOverride)
	if err != nil {
		return err
	}
	f.WithFileReader(ReadValueFile)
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

// checkConfigFiles checks the files that the factory reads by their names,
// before it does (CheckFile, with MaxFile): the configuration file, its
// hostmap, every override that the hostmap names, whatever its host, and the
// override of the caller. The files are found as the factory finds them. One
// that the factory does not find, and a hostmap that cannot be parsed, are
// left to the factory, which has its own error for them.
func checkConfigFiles(f *configloader.Factory, configFile, override string) error {
	if configFile == "" {
		// the factory answers for it
		return nil
	}
	abs, baseDir, err := f.ResolveConfigFile(configFile)
	if err != nil {
		return nil
	}
	hostmap := PathSetting{
		Name: configHostmapSetting,
		Path: abs + hostmapSuffix,
	}
	files := []PathSetting{
		{
			Name: configFileSetting,
			Path: abs,
		},
		hostmap,
	}
	if override != "" {
		resolved, _, err := f.ResolveConfigFile(override)
		if err == nil {
			files = append(files, PathSetting{
				Name: configOverrideSetting,
				Path: resolved,
			})
		}
	}
	err = CheckFiles(files, MaxFile)
	if err != nil {
		return err
	}
	return CheckFiles(hostOverrides(hostmap, baseDir), MaxFile)
}

// hostOverrides returns the override files that a hostmap names, each from
// the folder of the configuration file when its name is relative, as the
// factory resolves the one of its host. A hostmap that is not there or
// cannot be read or parsed names none.
func hostOverrides(hostmap PathSetting, baseDir string) []PathSetting {
	_, err := os.Stat(hostmap.Path)
	if err != nil {
		return nil
	}
	raw, err := ReadFile(hostmap, MaxFile)
	if err != nil {
		return nil
	}
	var hmap configloader.Hostmap
	err = yaml.Unmarshal(raw, &hmap)
	if err != nil {
		return nil
	}
	files := make([]PathSetting, 0, len(hmap.Override))
	for host, file := range hmap.Override {
		if file == "" {
			continue
		}
		if !filepath.IsAbs(file) {
			file = filepath.Join(baseDir, file)
		}
		files = append(files, PathSetting{
			Name: fmt.Sprintf(configHostOverrideSetting, host),
			Path: file,
		})
	}
	return files
}
