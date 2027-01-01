package agentflags

import (
	"flag"
	"fmt"
	"strconv"
)

type ebpfFlag struct {
	value, disable bool
	apply          func(bool) error
}

func (f *ebpfFlag) IsBoolFlag() bool { return true }
func (f *ebpfFlag) String() string   { return strconv.FormatBool(f.value) }
func (f *ebpfFlag) Get() any         { return f.value }

func (f *ebpfFlag) Set(raw string) error {
	value, err := strconv.ParseBool(raw)
	if err != nil {
		return err
	}
	if err := f.apply(value != f.disable); err != nil {
		return err
	}
	f.value = value
	return nil
}

// BindEBPF tracks both spellings as one choice, with nil defaults for optional provisioning flags.
func BindEBPF(fs *flag.FlagSet, prefix string, defaultEnabled *bool, enableUsage, disableUsage string) *bool {
	enabled, seen := defaultEnabled != nil && *defaultEnabled, false
	apply := func(value bool) error {
		if seen && enabled != value {
			return fmt.Errorf("--%senable-ebpf conflicts with --%sdisable-ebpf", prefix, prefix)
		}
		enabled, seen = value, true
		return nil
	}
	bind := func(name, usage string, f *ebpfFlag) {
		if defaultEnabled == nil {
			fs.BoolFunc(prefix+name, usage, f.Set)
		} else {
			fs.Var(f, prefix+name, usage)
		}
	}
	bind("enable-ebpf", enableUsage, &ebpfFlag{value: enabled, apply: apply})
	bind("disable-ebpf", disableUsage, &ebpfFlag{disable: true, apply: apply})
	return &enabled
}
