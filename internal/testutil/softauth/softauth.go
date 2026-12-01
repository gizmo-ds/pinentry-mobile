package softauth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/protocol"
)

type Authenticator struct {
	rpID         string
	origin       string
	userHandle   []byte
	credentialID []byte
	privateKey   *ecdsa.PrivateKey
	signCount    uint32
}

func New(rpID, origin string, userHandle []byte) (*Authenticator, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	credentialID := make([]byte, 16)
	if _, err := rand.Read(credentialID); err != nil {
		return nil, err
	}
	return &Authenticator{rpID: rpID, origin: origin, userHandle: userHandle, credentialID: credentialID, privateKey: key}, nil
}

func (a *Authenticator) CredentialID() []byte {
	return append([]byte(nil), a.credentialID...)
}

func (a *Authenticator) Register(challenge protocol.URLEncodedBase64, prfEnabled bool) ([]byte, error) {
	clientData, err := a.clientDataJSON("webauthn.create", challenge)
	if err != nil {
		return nil, err
	}
	authData := a.authenticatorData(true)
	coseKey := map[int]any{
		1: 2, 3: -7, -1: 1,
		-2: a.privateKey.PublicKey.X.FillBytes(make([]byte, 32)),
		-3: a.privateKey.PublicKey.Y.FillBytes(make([]byte, 32)),
	}
	encodedKey, err := cbor.Marshal(coseKey)
	if err != nil {
		return nil, err
	}
	authData = append(authData, make([]byte, 16)...)
	var credentialLength [2]byte
	binary.BigEndian.PutUint16(credentialLength[:], uint16(len(a.credentialID)))
	authData = append(authData, credentialLength[:]...)
	authData = append(authData, a.credentialID...)
	authData = append(authData, encodedKey...)
	attestation, err := cbor.Marshal(map[string]any{
		"fmt": "none", "attStmt": map[string]any{}, "authData": authData,
	})
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{
		"id":    encode(a.credentialID),
		"rawId": encode(a.credentialID),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    encode(clientData),
			"attestationObject": encode(attestation),
		},
		"clientExtensionResults": map[string]any{"prf": map[string]any{"enabled": prfEnabled}},
	})
}

func (a *Authenticator) Assert(challenge protocol.URLEncodedBase64) ([]byte, error) {
	clientData, err := a.clientDataJSON("webauthn.get", challenge)
	if err != nil {
		return nil, err
	}
	a.signCount++
	authData := a.authenticatorData(false)
	clientDataHash := sha256.Sum256(clientData)
	signed := append(append([]byte(nil), authData...), clientDataHash[:]...)
	digest := sha256.Sum256(signed)
	signature, err := ecdsa.SignASN1(rand.Reader, a.privateKey, digest[:])
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{
		"id":    encode(a.credentialID),
		"rawId": encode(a.credentialID),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    encode(clientData),
			"authenticatorData": encode(authData),
			"signature":         encode(signature),
			"userHandle":        encode(a.userHandle),
		},
		"clientExtensionResults": map[string]any{},
	})
}

func (a *Authenticator) authenticatorData(attested bool) []byte {
	rpHash := sha256.Sum256([]byte(a.rpID))
	data := append([]byte(nil), rpHash[:]...)
	flags := byte(0x05)
	if attested {
		flags |= 0x40
	}
	data = append(data, flags)
	var count [4]byte
	binary.BigEndian.PutUint32(count[:], a.signCount)
	return append(data, count[:]...)
}

func (a *Authenticator) clientDataJSON(ceremony string, challenge protocol.URLEncodedBase64) ([]byte, error) {
	return json.Marshal(map[string]any{
		"type":        ceremony,
		"challenge":   encode(challenge),
		"origin":      a.origin,
		"crossOrigin": false,
	})
}

func encode(value []byte) string {
	return base64.RawURLEncoding.EncodeToString(value)
}
