package transportops

import (
	"fmt"

	Client "github.com/erfanheydarzade/NexTalk/client"
	"github.com/erfanheydarzade/NexTalk/internal/idmatch"
)

// IdentityInit creates a fresh identity, persists it, and selects it.
func IdentityInit(d *Deps) error {
	cl := Client.NewClient()
	if d.Session != nil {
		d.Session.Identity = cl.Id
	}
	if d.JSON {
		return d.JSONOut(map[string]any{"id": cl.Id})
	}
	d.Human("✓ Identity created and selected")
	d.Human("")
	d.Human("ID:")
	d.Human("%s", cl.Id)
	d.Human("")
	d.Human("[i] Next: `use relay <id>` (see `transport list`), then")
	d.Human("    `transport register-identity` — peers cannot reach you until this")
	d.Human("    identity's pubkey is registered with the Router — then `peer connect <peer>`.")
	return nil
}

// IdentityLoad loads an existing identity and selects it.
func IdentityLoad(d *Deps, id string) error {
	id, rerr := ResolveIdentity(id)
	if rerr != nil {
		return fmt.Errorf("load identity: %w", rerr)
	}
	cl, err := Client.LoadClient(id)
	if err != nil {
		return fmt.Errorf("load identity: %w", err)
	}
	if d.Session != nil {
		d.Session.Identity = cl.Id
	}
	if d.JSON {
		return d.JSONOut(map[string]any{"id": cl.Id, "sessions": len(cl.Sessions)})
	}
	d.Human("✓ Loaded identity %s (%d session(s)).", shortHex(cl.Id), len(cl.Sessions))
	return nil
}

// ResolveIdentity expands a typed identity (exact ID or unique prefix of at
// least idmatch.MinPrefix characters) to a full local identity ID. Unlike
// peers, an identity must exist locally, so unknown input is an error.
func ResolveIdentity(input string) (string, error) {
	id, literal, err := idmatch.Resolve(input, idmatch.LocalIdentities())
	if err != nil {
		return "", err
	}
	if literal {
		return "", fmt.Errorf("no local identity matches %q (try `identity list`)", input)
	}
	return id, nil
}

// IdentityList lists local <id>.json identities in the active data directory.
func IdentityList(d *Deps) error {
	ids := idmatch.LocalIdentities()
	if d.JSON {
		return d.JSONOut(map[string]any{"identities": ids})
	}
	if len(ids) == 0 {
		d.Human("No local identities. Run `identity init`.")
		return nil
	}
	d.Human("Local identities:")
	for _, id := range ids {
		mark := " "
		if d.Session != nil && d.Session.Identity == id {
			mark = "*"
		}
		d.Human(" %s %s", mark, id)
	}
	return nil
}

// IdentityUse selects the active identity without reloading anything else.
func IdentityUse(d *Deps, id string) error {
	id, rerr := ResolveIdentity(id)
	if rerr != nil {
		return fmt.Errorf("load identity: %w", rerr)
	}
	if _, err := Client.LoadClient(id); err != nil {
		return fmt.Errorf("load identity: %w (try `identity list` to see local IDs)", err)
	}
	if d.Session != nil {
		d.Session.Identity = id
	}
	if d.JSON {
		return d.JSONOut(map[string]any{"identity": id})
	}
	d.Human("✓ Using identity %s.", shortHex(id))
	return nil
}

// IdentityInfo shows the active identity. Private key material is never
// printed; only the peer ID and session count.
func IdentityInfo(d *Deps) error {
	id := ""
	if d.Session != nil {
		id = d.Session.Identity
	}
	if id == "" {
		return fmt.Errorf("no identity selected (`use identity` or `identity load`)")
	}
	cl, err := Client.LoadClient(id)
	if err != nil {
		return fmt.Errorf("load identity: %w", err)
	}
	if d.JSON {
		return d.JSONOut(map[string]any{"id": cl.Id, "sessions": len(cl.Sessions)})
	}
	d.Human("Identity: %s", cl.Id)
	d.Human("Sessions: %d", len(cl.Sessions))
	return nil
}
