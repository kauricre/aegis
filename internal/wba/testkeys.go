// Copied from github.com/TecharoHQ/samesame v1.0.0 (testkeys.go), AGPL-3.0, and modified for Aegis from 2026-12-21.

package wba

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"

	"github.com/lestrrat-go/jwx/v4/jwk"
)

// rfc9421TestKeys are the public test keys from RFC 9421 Appendix B.1. The
// Web Bot Auth test vectors use them, so they are widely published. Section
// 6.8 of the protocol draft says verifiers SHOULD reject them.
var rfc9421TestKeys = map[string]string{
	"RFC 9421 B.1.1 test-key-rsa": `-----BEGIN RSA PUBLIC KEY-----
MIIBCgKCAQEAhAKYdtoeoy8zcAcR874L8cnZxKzAGwd7v36APp7Pv6Q2jdsPBRrw
WEBnez6d0UDKDwGbc6nxfEXAy5mbhgajzrw3MOEt8uA5txSKobBpKDeBLOsdJKFq
MGmXCQvEG7YemcxDTRPxAleIAgYYRjTSd/QBwVW9OwNFhekro3RtlinV0a75jfZg
kne/YiktSvLG34lw2zqXBDTC5NHROUqGTlML4PlNZS5Ri2U4aCNx2rUPRcKIlE0P
uKxI4T+HIaFpv8+rdV6eUgOrB2xeI1dSFFn/nnv5OoZJEIB+VmuKn3DCUcCZSFlQ
PSXSfBDiUGhwOw76WuSSsf1D4b/vLoJ10wIDAQAB
-----END RSA PUBLIC KEY-----`,
	"RFC 9421 B.1.2 test-key-rsa-pss": `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAr4tmm3r20Wd/PbqvP1s2
+QEtvpuRaV8Yq40gjUR8y2Rjxa6dpG2GXHbPfvMs8ct+Lh1GH45x28Rw3Ry53mm+
oAXjyQ86OnDkZ5N8lYbggD4O3w6M6pAvLkhk95AndTrifbIFPNU8PPMO7OyrFAHq
gDsznjPFmTOtCEcN2Z1FpWgchwuYLPL+Wokqltd11nqqzi+bJ9cvSKADYdUAAN5W
Utzdpiy6LbTgSxP7ociU4Tn0g5I6aDZJ7A8Lzo0KSyZYoA485mqcO0GVAdVw9lq4
aOT9v6d+nb4bnNkQVklLQ3fVAvJm+xdDOp9LCNCN48V2pnDOkFV6+U9nV5oyc6XI
2wIDAQAB
-----END PUBLIC KEY-----`,
	"RFC 9421 B.1.3 test-key-ecc-p256": `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEqIVYZVLCrPZHGHjP17CTW0/+D9Lf
w0EkjqF7xB4FivAxzic30tMM4GF+hR6Dxh71Z50VGGdldkkDXZCnTNnoXQ==
-----END PUBLIC KEY-----`,
	"RFC 9421 B.1.4 test-key-ed25519": `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAJrQLj5P/89iXES9+vFgrIy29clF9CC/oPPsw3c5D0bs=
-----END PUBLIC KEY-----`,
}

// jwkTestKeys are published test keys given as JWKs. RFC 9881 Appendix C.2
// is the public half of the ML-DSA-44 key in Appendix C.1.1, which the
// protocol draft's Appendix E.3 vectors use. It is a JWK and not a PEM
// because x509 parses an ML-DSA PEM with crypto/mldsa, which fails in the
// FIPS 140-3 v1.0.0 module, and mustThumbprintTestKeys panics on a key it
// cannot parse when the package loads.
var jwkTestKeys = map[string]string{
	"RFC 9881 C.2 ML-DSA-44": `{"kty":"AKP","alg":"ML-DSA-44","pub":"` +
		`17K0clSq4NtF55MNSpjSyX2PE5fReJ2voXAksxbpvslPyZRtQvGbeadBO7qjPnFJ` +
		`y0LtURVpOsBB-suYit61_g4dhjEYSZW1ksOX0ilOLhT5CqQUujgmiZrEP0zMrLwm` +
		`6agyuVEY1ctDPL75ZgsAE44IF_YediyidMNq1VTrIqrBFi5KsBrLoeOMTv2PgLZb` +
		`Mz0PcuVd_nHOnB67mInnxWEGwP1zgDoq7P6v3teqPLLO2lTRK9jNNqeM-XWUO0er` +
		`0l6ICsRS5XQu0ejRqCr6huWQx1jBWuTShA2SvKGlCQ9ASWWX_KfYuVE_GhvabpUK` +
		`qpjeRnUH1KT1pPBZkhZYLDVy9i7aiQWrNYFnDEoCd3oz4Mpylf2PT_bRoKOnaD1l` +
		`9fX3_GDaAj6CbF-SFEwC99G6EHWYdVPqk2f8122ZC3-pnNRa_biDbUPkWfUYffBY` +
		`R5cJoB6mg1k1-nBGCZDNPcG6QBupS6sd3kGsZ6szGdysoGBI1MTu8n7hOpwX0FOP` +
		`Qw8tZC3CQVZg3niHfY2KvHJSOXjAQuQoX0MZhGxEEmJCl2hEwQ5Va6IVtacZ5Z0M` +
		`ayqW05hZBx_cws3nUkp77a5U6FsxjoVOj-Ky8-36yXGRKCcKr9HlBEw6T9r9n_Mf` +
		`kHhLjo5FlhRKDa9YZRHT2ZYrnqla8Ze05fxg8rHtFd46W-9fib3HnZEFHZsoFudP` +
		`pUUx79wcvnTUSIV_R2vNWPIcC2U7O3ak4HamVZowJxhVXMY_dIWaq6uSXwI4YcqM` +
		`0Pe62yhx9n1VMm10URNa1F9KG6aRGPuyyKMO7JOS7z-XcGbJrdXHEMxkexUU0hfZ` +
		`WMcBfD6Q_SDATmdLkEhuk3CjGgAdMvRzl55JBnSefkd_oLdFCPil8jeDErg8Jb04` +
		`jKCw__dHi69CtxZn7arJfEaxKWQ-WG5bBVoMIRlG1PNuZ1vtWGD6BCoxXZgmFk1q` +
		`kjfDWl-_SVSQpb1N8ki5XEqud4S2BWcxZqxCRbW0sIKgnpMj5i8geMW3Z4NEbe_X` +
		`Nq06NwLUmwiYRJAKYYMzl7xEGbMNepegs4fBkRR0xNQbU-Mql3rLbw6nXbZbs55Z` +
		`5wHnaVfe9vLURVnDGncSK1IE47XCGfFoixTtC8C4AbPm6C3NQ-nA6fQXRM2YFb0b` +
		`yIINi7Ej8E-s0bG2hd1aKxuNu_PtkzZw8JWhgLTxktCLELj6u9_MKyRRjjLuoKXg` +
		`yQTKhEeACD87DNLQuLavZ7w1W5SUAl3HsKePqA46Lb_rUTKIUdYHgZjpSTZRrnh-` +
		`wCUfkiujDp9R32Km1yeEzz3SBTkxdt-jJKUSvZSXCjbdNKUUqGeR8Os28BRbCatk` +
		`ZRtKAxOymWEaKhxIiRYnWYdooxFAYLpEQ0ht9RUioc6IswmFwhb45u0XjdVnswSg` +
		`1Mr7qIKig0LxepqiauWNtjAIPSw1j99WbD9dYqQoVnvJ6ozpXKoPNUdLC_qPM5ol` +
		`CrTfzyCDvo7vvBBV4Y_hU3DuyyYFZtg_8GshGq7EPKKbVMzQD4gVokZe8LRlFcx-` +
		`QfMSTwnv_3OTCatYspoUWaALzlA46TjJZ49y6w5O5f2q5m2fhXP8l_xCtJWfS_i2` +
		`HXhDPoawM11ukZHE2L9IezkFwQjP1qwksM633LfPUfhNDtaHuV6uscUzwG8NlwI9` +
		`kqcIJYN7Wbpst9TlawqHwgOGKujzFbpZJejt76Z5NpoiAnZhUfFqll-fgeznbMBw` +
		`tVhp5NuXhM8FyDCzJCyDEg"}`,
}

// knownTestKeys maps the thumbprint of each published test key to its name.
var knownTestKeys = mustThumbprintTestKeys()

func mustThumbprintTestKeys() map[string]string {
	result := make(map[string]string, len(rfc9421TestKeys)+len(jwkTestKeys))

	for name, data := range rfc9421TestKeys {
		block, _ := pem.Decode([]byte(data))
		if block == nil {
			panic(fmt.Sprintf("samesame: can't decode PEM for %s", name))
		}

		var (
			raw any
			err error
		)
		switch block.Type {
		case "RSA PUBLIC KEY":
			raw, err = x509.ParsePKCS1PublicKey(block.Bytes)
		default:
			raw, err = x509.ParsePKIXPublicKey(block.Bytes)
		}
		if err != nil {
			panic(fmt.Sprintf("samesame: can't parse %s: %v", name, err))
		}

		k, err := jwk.Import[jwk.Key](raw)
		if err != nil {
			panic(fmt.Sprintf("samesame: can't import %s: %v", name, err))
		}

		id, err := Thumbprint(k)
		if err != nil {
			panic(fmt.Sprintf("samesame: can't thumbprint %s: %v", name, err))
		}

		result[id] = name
	}

	for name, data := range jwkTestKeys {
		k, err := jwk.ParseKey([]byte(data))
		if err != nil {
			panic(fmt.Sprintf("samesame: can't parse %s: %v", name, err))
		}

		id, err := Thumbprint(k)
		if err != nil {
			panic(fmt.Sprintf("samesame: can't thumbprint %s: %v", name, err))
		}

		result[id] = name
	}

	return result
}

// IsTestKey reports whether the thumbprint belongs to a published test key.
func IsTestKey(thumbprint string) bool {
	_, ok := knownTestKeys[thumbprint]
	return ok
}
