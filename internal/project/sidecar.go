package project

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/qunerve/qunerve/internal/security/layout"
)

// CreateSidecar implements `sidecar new <name>`. It declares a sidecar —
// who it is, nothing more — without creating any
// security material. name is validated with layout.ValidName before it
// becomes any part of a filesystem path — the same rule every other named
// entity this package writes (a deployment, a domain) is held to — so a
// name like "../../outside" is refused outright rather than resolving
// sidecars/<name>.yaml outside the project. The declaration is marshaled
// from SidecarConfig, not hand-written, so its shape can never drift from
// what LoadSidecarConfig decodes, and it is published with
// writeTempThenLinkNoReplace so a declaration that appears between this
// call's existence check and its write — a concurrent `sidecar new` for
// the same name — stops this write rather than losing to it silently.
func CreateSidecar(projectDir, name string) (string, error) {
	if !layout.ValidName(name) {
		return "", fmt.Errorf("sidecar name %q must be non-empty and use only letters, digits, '-', or '_'", name)
	}
	sidecarsDir := filepath.Join(projectDir, "sidecars")
	if err := mkdirAll(sidecarsDir); err != nil {
		return "", err
	}
	sidecarPath := filepath.Join(sidecarsDir, name+".yaml")

	var cfg SidecarConfig
	cfg.Node.ID = name
	cfg.Node.IPCSocketPath = filepath.Join(".qunerve", "run", name+".sock")

	body, err := marshalDocument("sidecars/"+name+".yaml", &cfg)
	if err != nil {
		return "", err
	}
	if err := writeTempThenLinkNoReplace(sidecarPath, body, layout.PublicFileMode); err != nil {
		if errors.Is(err, os.ErrExist) {
			return "", fmt.Errorf("%s already exists; sidecar new never overwrites a declaration", sidecarPath)
		}
		return "", err
	}
	if err := syncDir(sidecarsDir); err != nil {
		return "", err
	}
	return sidecarPath, nil
}
