package shellcmd

import (
	"fmt"
	"strings"
)

// Parse splits argv into positional arguments and named command parameters.
// Parameters use command syntax rather than executable-style flags:
//
//	xfer send file "photo.png" to <peer>
//	xfer recv ticket <ticket> out "photo.png"
//	xfer send file photo.png to <peer> json
//
// A parameter with a value consumes the following word. Boolean parameters
// are enabled by their bare name; an explicit true/false value may follow to
// override a saved boolean profile default. Parameter names come from the command's
// declared Flag specs; the Flag type is retained as internal metadata so
// handlers and completion share one schema.
func Parse(argv []string, spec []Flag) (positional []string, values map[string]string, err error) {
	byName := map[string]Flag{}
	values = map[string]string{}

	for _, f := range spec {
		byName[f.Name] = f
		if !f.IsBool && f.Default != "" {
			values[f.Name] = f.Default
		}
		if f.IsBool {
			values[f.Name] = "false"
		}
	}

	set := func(name, value string, f Flag) error {
		if f.IsBool {
			lower := strings.ToLower(value)
			if lower != "true" && lower != "false" && lower != "1" && lower != "0" && lower != "yes" && lower != "no" {
				return fmt.Errorf("parameter %s wants true/false, got %q", name, value)
			}
			values[name] = lower
			return nil
		}
		values[name] = value
		return nil
	}

	for i := 0; i < len(argv); i++ {
		w := argv[i]
		if f, ok := byName[w]; ok {
			if f.IsBool {
				values[f.Name] = "true"
				if i+1 < len(argv) && isBoolLiteral(argv[i+1]) {
					i++
					values[f.Name] = strings.ToLower(argv[i])
				}
				continue
			}
			if i+1 >= len(argv) {
				return nil, nil, fmt.Errorf("parameter %s needs a value", f.Name)
			}
			i++
			if err := set(f.Name, argv[i], f); err != nil {
				return nil, nil, err
			}
			continue
		}

		// Dashes are deliberately not a second syntax. This is an interactive
		// command shell, not a program pretending to be an argv parser.
		if strings.HasPrefix(w, "-") {
			return nil, nil, fmt.Errorf("unknown command parameter %q; use `%s <value>` syntax", w, strings.TrimLeft(w, "-"))
		}

		positional = append(positional, w)
	}

	var missing []string
	for _, f := range spec {
		if f.Required && values[f.Name] == "" {
			missing = append(missing, f.Name)
		}
	}
	if len(missing) > 0 {
		return nil, nil, fmt.Errorf("missing required parameter(s): %s", strings.Join(missing, ", "))
	}
	return positional, values, nil
}

// ApplyDefaults returns a copy of spec in which every non-boolean flag named
// in defaults carries that value as its Default. Parse then treats it as the
// value used when the parameter is not typed, and a Required flag that has a
// default is satisfied. A typed parameter always overrides it, and the
// caller's spec is not modified.
//
// Defaults for names the command does not declare are ignored, so one
// profile-wide default (say `via`) applies only where it makes sense.
// Boolean defaults are applied after parsing with ApplyBoolDefaults.
func ApplyDefaults(spec []Flag, defaults map[string]string) []Flag {
	if len(defaults) == 0 {
		return spec
	}
	out := make([]Flag, len(spec))
	copy(out, spec)
	for i, f := range out {
		if f.IsBool {
			continue
		}
		if v, ok := defaults[f.Name]; ok && v != "" {
			out[i].Default = v
		}
	}
	return out
}

// ApplyBoolDefaults applies true boolean defaults only when the user did not
// type that parameter. An explicit `json false` therefore wins over a saved
// default, just as a typed value does for string parameters.
func ApplyBoolDefaults(spec []Flag, defaults map[string]string, values map[string]string, argv []string) {
	typed := make(map[string]bool)
	for _, word := range argv {
		for _, f := range spec {
			if f.IsBool && word == f.Name {
				typed[f.Name] = true
			}
		}
	}
	for _, f := range spec {
		if !f.IsBool || typed[f.Name] {
			continue
		}
		switch strings.ToLower(defaults[f.Name]) {
		case "true", "yes", "1":
			values[f.Name] = "true"
		}
	}
}

func isBoolLiteral(s string) bool {
	switch strings.ToLower(s) {
	case "true", "false", "1", "0", "yes", "no":
		return true
	default:
		return false
	}
}

// HasFlag reports whether spec declares a parameter called name.
func HasFlag(spec []Flag, name string) bool {
	for _, f := range spec {
		if f.Name == name {
			return true
		}
	}
	return false
}
