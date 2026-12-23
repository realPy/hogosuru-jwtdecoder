package rs512_test

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/realPy/hogosuru-jwtdecoder/crypto/rs512"
	"github.com/stretchr/testify/require"
)

// Signed with openssl; the private key was thrown away.
var (
	jwt = `eyJhbGciOiJSUzUxMiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiYWRtaW4iOnRydWUsImlhdCI6MTUxNjIzOTAyMn0.BOsvTflkZeJZPHWdGdPP1vN9tjsNjmzUL5fEWcXQAlCUbJyjyi2TE9otZqi0h1euD4sT5-6po_-hwNSxe-3tDLuyOCRAtDWVUhNVk8O2EhzOH78aSImC5g6SzaDnmho9vj05qtx2WfpxCmpag32ww873ux6ikfjXiXmUH6lExU7Mz3NPO-CmeoJIHYeRaU_ptQtViM0uYyw-R0l-iqDkeTirTLvhrntxiX5C_D7yZqLMh037PViNnZrlARWa1rUNJsSGcR6nvw8k4KeTl2oOiwNwcPBfyfmfXk1U69MjMPX7ENPncE9Qsei-PxVkRQkCejcp9idMJOqH-tdj-m7ojg`
	key = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArv89XJuovKuhwgUZOero
GWTU8Xr75A+zCseEpEGhkwKffbf3Y8oR2/ieDGaxB5ZdxkgzEmuxug5zRzx4aLaa
Dfkpiy62Qn6D8U1c5niiTqCbSRZKCQrnHXXFbd1KzlxhZkKUSuqKCS4cLDbuAbi3
3KCpTB2OY3qxnDrb5oGOv9mMBxGh4ILvr79RJIaeKcqYaBhgnFw2n3ZbBHW0rZKh
mW7rzZxS9Yn5w3vbihJES+YnpfKJL9YEa/iKu3eMsaH7fG4T47SwBeD6gkh8P00S
jN2P7UNDaAppyHyzxj7SrnbmSraU+a8/WybKGs3uWD4KJYe1FI1NTQVIx+eo0Htk
4wIDAQAB
-----END PUBLIC KEY-----`
)

func TestCheckRS512(t *testing.T) {

	t.Run("valid key", func(t *testing.T) {
		v := strings.SplitN(jwt, ".", 3)
		sig, err := base64.RawURLEncoding.DecodeString(v[2])
		require.NoError(t, err)
		require.NoError(t, rs512.CheckRS512([]byte(v[0]+"."+v[1]), sig, []byte(key)))
	})

	t.Run("invalid key", func(t *testing.T) {
		v := strings.SplitN(jwt, ".", 3)
		sig, err := base64.RawURLEncoding.DecodeString(v[2])
		require.NoError(t, err)
		require.EqualError(t, rs512.CheckRS512([]byte(v[0]+"."+v[1]), sig, []byte("key")), "failed to decode PEM block containing public key")
	})

}
