package did

import (
	"bytes"
	"errors"

	"github.com/DIMO-Network/node-services/did-directory/internal/strictjson"
)

// DecodeOperation decodes an operation as a client submits it or a log carries
// it. It is the only way one enters the registry or a mirror. A key that is
// unknown, in the wrong case or repeated is ErrUnknownField, nested objects and
// map keys included: encoding/json would drop a misspelled pqCommits and the
// owner would believe in a commitment the DID does not have. Anything but a JSON
// object is refused too: encoding/json reads null as an empty operation.
func DecodeOperation(data []byte) (*Operation, error) {
	if !bytes.HasPrefix(bytes.TrimLeft(data, " \t\r\n"), []byte("{")) {
		return nil, errors.New("an operation is a JSON object")
	}
	var op Operation
	if err := strictjson.Decode(data, &op); err != nil {
		return nil, err
	}
	return &op, nil
}
