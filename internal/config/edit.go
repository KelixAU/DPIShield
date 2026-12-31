package config

import (
	"encoding/json"
	"errors"
	"os"

	"github.com/Shuushi0/AutoDPI/internal/fsx"
)

// Set replaces one key in a raw configuration, keeping the rest of it.
func Set(raw map[string]json.RawMessage, key string, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return // a value that cannot be written is one the caller already holds
	}
	raw[key] = b
}

// Edit changes config.json in place, keeping every key it is not told about,
// and refuses a result the service could not start with. A file the service
// cannot use is one it ignores already: the change starts from the defaults it
// is running on.
func Edit(path string, change func(raw map[string]json.RawMessage, cur Config)) error {
	raw := map[string]json.RawMessage{}
	cur := Default()
	if b, err := os.ReadFile(path); err == nil {
		if c, perr := Parse(b); perr == nil && json.Unmarshal(b, &raw) == nil && raw != nil {
			cur = c
		} else {
			raw = map[string]json.RawMessage{}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	change(raw, cur)
	data, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return err
	}
	if _, err := Parse(data); err != nil {
		return err
	}
	return fsx.WriteFile(path, append(data, '\n'), 0o644)
}
