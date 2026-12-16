package ntxreg

// BuiltinKeyring returns the publisher keys shipped with this client. It is
// the equivalent of a Linux distribution's packaged keyring: the keys the
// project itself vouches for, so `nextalk transport install nextalk-relay`
// works on a fresh machine with no manual key import.
//
// Adding a key here is a release decision, not a runtime one. The private half
// of every key listed must stay offline (or in a CI secret); only the public
// half is ever committed.
//
// Key rotation is additive: append a new key id and leave the old one active
// until every published descriptor has been re-signed, then mark it revoked.
func BuiltinKeyring() *Keyring {
	kr := NewKeyring()
	kr.Publishers = []Publisher{
		{
			ID:   "nextalk",
			Name: "NexTalk Project",
			Keys: []Key{
				// The maintainer adds the release-signing public key here after
				// running `nextalk registry keygen`. Until then the publisher is
				// present but has no active key, and installs stop with a clear
				// "not trusted" message that names the exact command to run.
				//
				// Example:
				//   {ID: "nextalk-2026-01", PublicKey: "<base64>", Status: KeyActive},
			},
		},
	}
	return kr
}

// MergeKeyrings overlays user on top of base. User entries win on the same
// (publisher, key id) pair — that is how a user revokes a built-in key: they
// record the same key id with status "revoked".
func MergeKeyrings(base, user *Keyring) *Keyring {
	out := NewKeyring()
	if base != nil {
		out.Publishers = append(out.Publishers, base.Clone().Publishers...)
	}
	if user == nil {
		return out
	}
	for _, up := range user.Publishers {
		found := false
		for i := range out.Publishers {
			if out.Publishers[i].ID != up.ID {
				continue
			}
			found = true
			for _, uk := range up.Keys {
				replaced := false
				for j := range out.Publishers[i].Keys {
					if out.Publishers[i].Keys[j].ID == uk.ID {
						out.Publishers[i].Keys[j] = uk
						replaced = true
						break
					}
				}
				if !replaced {
					out.Publishers[i].Keys = append(out.Publishers[i].Keys, uk)
				}
			}
			if up.Name != "" {
				out.Publishers[i].Name = up.Name
			}
			break
		}
		if !found {
			out.Publishers = append(out.Publishers, Publisher{ID: up.ID, Name: up.Name, Keys: append([]Key(nil), up.Keys...)})
		}
	}
	return out
}

// LoadDefaultKeyring loads the user keyring and overlays it on the built-in
// one. A missing user file is not an error.
func LoadDefaultKeyring(path string) (*Keyring, error) {
	user, err := LoadKeyring(path)
	if err != nil {
		return nil, err
	}
	return MergeKeyrings(BuiltinKeyring(), user), nil
}
