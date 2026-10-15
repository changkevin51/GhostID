package githubcollect

import (
	"bytes"
	"encoding/json"
)

func containsCredential(b []byte, token string) bool {
	quoted, _ := json.Marshal(token)
	return bytes.Contains(b, []byte(token)) || len(quoted) > 2 && bytes.Contains(b, quoted[1:len(quoted)-1])
}
