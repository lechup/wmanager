package winagent

import (
	"encoding/json/v2"
	"errors"
	"fmt"

	"github.com/lechup/wmanager/internal/agentproto"
)

// ErrKeysNotRead is a read of the BitLocker recovery keys that failed: its message never holds a password.
var ErrKeysNotRead = errors.New("the BitLocker recovery keys couldn't be read")

// parseKeys reads the script's output: the keys in form only (a form it doesn't know is an error naming the drive),
// the ids in upper case.
func parseKeys(raw []byte) ([]agentproto.BitLockerKey, []string, error) {
	var got struct {
		Keys   []agentproto.BitLockerKey `json:"keys"`
		Unread []string                  `json:"unread"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		return nil, nil, fmt.Errorf("%w: its output isn't the JSON expected", ErrKeysNotRead) // never the output itself
	}
	keys := make([]agentproto.BitLockerKey, 0, len(got.Keys))
	for _, k := range got.Keys {
		k.Protector = agentproto.NormalProtector(k.Protector)
		if !agentproto.ValidDrive(k.Drive) || !agentproto.ValidProtector(k.Protector) || !agentproto.ValidRecoveryPassword(k.Password) {
			return nil, nil, fmt.Errorf("%w: a key of the drive %.4q not in form", ErrKeysNotRead, k.Drive)
		}
		keys = append(keys, k)
	}
	unread := []string{}
	for _, d := range got.Unread {
		if agentproto.ValidDrive(d) {
			unread = append(unread, d)
		}
	}
	return keys, unread, nil
}
