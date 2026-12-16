package ntxreg

import (
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
)

// CurrentPlatform reports the platform identifier this client should download
// for. The browser build always reports "wasm" (it can only run sandboxed
// WebAssembly modules); native builds map onto the release matrix
// (`linux-amd64`, `linux-arm64`, `linux-armv7`, `darwin-*`, `windows-*`).
func CurrentPlatform() string {
	if runtime.GOOS == "js" {
		return "wasm"
	}
	goos, goarch := runtime.GOOS, runtime.GOARCH
	if goarch == "arm" {
		// The release matrix publishes one 32-bit ARM artifact, built with
		// GOARM=7; it runs on armv7 and above. (armv6 hardware is not a
		// supported target for NexTalk.)
		return goos + "-armv7"
	}
	return goos + "-" + goarch
}

// CompareVersions compares two semantic versions (MAJOR.MINOR.PATCH with an
// optional pre-release). It returns -1, 0 or 1. A pre-release sorts before the
// corresponding release, per semver.
func CompareVersions(a, b string) (int, error) {
	pa, err := parseVersion(a)
	if err != nil {
		return 0, err
	}
	pb, err := parseVersion(b)
	if err != nil {
		return 0, err
	}
	for i := 0; i < 3; i++ {
		if pa.num[i] != pb.num[i] {
			if pa.num[i] < pb.num[i] {
				return -1, nil
			}
			return 1, nil
		}
	}
	// Equal core versions: a pre-release sorts before a release.
	switch {
	case pa.pre == "" && pb.pre == "":
		return 0, nil
	case pa.pre == "":
		return 1, nil
	case pb.pre == "":
		return -1, nil
	}
	return comparePreRelease(pa.pre, pb.pre), nil
}

type parsedVersion struct {
	num [3]int
	pre string
}

func parseVersion(v string) (parsedVersion, error) {
	var out parsedVersion
	core := v
	if i := strings.IndexByte(v, '-'); i >= 0 {
		core, out.pre = v[:i], v[i+1:]
	}
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return out, fmt.Errorf("ntxreg: bad version %q", v)
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || (len(p) > 1 && p[0] == '0') {
			return out, fmt.Errorf("ntxreg: bad version %q", v)
		}
		out.num[i] = n
	}
	return out, nil
}

// comparePreRelease implements the semver dot-identifier comparison.
func comparePreRelease(a, b string) int {
	as := strings.Split(a, ".")
	bs := strings.Split(b, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		x, y := as[i], bs[i]
		if x == y {
			continue
		}
		xi, xErr := strconv.Atoi(x)
		yi, yErr := strconv.Atoi(y)
		switch {
		case xErr == nil && yErr == nil:
			if xi < yi {
				return -1
			}
			return 1
		case xErr == nil:
			return -1
		case yErr == nil:
			return 1
		default:
			if x < y {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(as) < len(bs):
		return -1
	case len(as) > len(bs):
		return 1
	}
	return 0
}

// ErrNoArtifact is returned when a descriptor does not publish anything for
// the client's platform. The message lists what IS available, because the
// usual cause is a native-only extension being installed in a browser.
var ErrNoArtifact = errors.New("ntxreg: no artifact for this platform")
