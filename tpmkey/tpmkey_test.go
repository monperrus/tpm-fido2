package tpmkey

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/simulator"
)

func newSim(t *testing.T) *TPM {
	t.Helper()
	s, err := simulator.OpenSimulator()
	if err != nil {
		t.Fatal(err)
	}
	k := New(s)
	t.Cleanup(func() { k.Close() })
	return k
}

var curves = map[Alg]elliptic.Curve{ES256: elliptic.P256(), ES384: elliptic.P384()}

// verify checks a DER signature over msg with the algorithm's hash.
func verify(alg Alg, pub *ecdsa.PublicKey, msg, sig []byte) bool {
	h := algs[alg].newHash()
	h.Write(msg)
	return ecdsa.VerifyASN1(pub, h.Sum(nil), sig)
}

func TestKeyLifecycle(t *testing.T) {
	for _, alg := range Algs {
		t.Run(alg.String(), func(t *testing.T) { testKeyLifecycle(t, alg) })
	}
}

func testKeyLifecycle(t *testing.T, alg Alg) {
	k := newSim(t)
	bind := sha256.Sum256([]byte("example.com"))
	other := sha256.Sum256([]byte("evil.com"))
	msg := []byte("hello")

	id, pub, err := k.NewKey(alg, bind[:], 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("credential id: %d bytes", len(id))
	if alg == ES256 && len(id) > 255 {
		t.Errorf("ES256 credential id too long for U2F: %d", len(id))
	}
	if pub.Curve != curves[alg] {
		t.Errorf("curve %s", pub.Curve.Params().Name)
	}
	if a, err := Algorithm(id); err != nil || a != alg {
		t.Errorf("Algorithm = %v, %v", a, err)
	}
	if f, _ := Flags(id); f != 2 {
		t.Errorf("flags = %d", f)
	}
	pub2, err := PublicKey(id)
	if err != nil || !pub.Equal(pub2) {
		t.Fatalf("PublicKey mismatch: %v", err)
	}

	sig, err := k.Sign(id, bind[:], msg)
	if err != nil {
		t.Fatal(err)
	}
	if !verify(alg, pub, msg, sig) {
		t.Fatal("signature does not verify")
	}
	h := algs[alg].newHash()
	h.Write(msg)
	sig, err = k.SignDigest(id, bind[:], h.Sum(nil))
	if err != nil || !verify(alg, pub, msg, sig) {
		t.Fatalf("SignDigest: %v", err)
	}
	if !k.Check(id, bind[:]) {
		t.Fatal("Check failed on valid credential")
	}

	// negative: wrong binding
	if _, err := k.Sign(id, other[:], msg); !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("wrong binding: got %v", err)
	}
	if k.Check(id, other[:]) {
		t.Fatal("Check accepted wrong binding")
	}
	// negative: tampered flags
	bad := bytes.Clone(id)
	bad[1] = 1
	if _, err := k.Sign(bad, bind[:], msg); !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("tampered flags: got %v", err)
	}
	// boundary: garbage / truncated
	for _, g := range [][]byte{nil, {1}, id[:len(id)-1], append(bytes.Clone(id), 0)} {
		if _, err := k.Sign(g, bind[:], msg); !errors.Is(err, ErrInvalidCredential) {
			t.Fatalf("garbage %x: got %v", g, err)
		}
	}
}

// TestES256TemplatesUnchanged pins the ES256 key templates: changing them
// would change new ES256 credential IDs and stop older builds loading them.
func TestES256TemplatesUnchanged(t *testing.T) {
	const (
		parent = "0023000b000304720000000600800043001000030010002088b1c45da3dc184d99215e089837916178130f918b0b69852454537571421bf90020aef01d82903760bf5447a988a8b95bdea7505e1a415d294d435ff9c8bdf543ec"
		child  = "0023000b00040472000000100018000b000300100020000000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000000"
	)
	p := parentTemplate([]byte("0123456789abcdef"), []byte("binding-binding-binding-binding!"), 2)
	if got := hex.EncodeToString(tpm2.Marshal(p)); got != parent {
		t.Errorf("parent template changed:\n%s", got)
	}
	if got := hex.EncodeToString(tpm2.Marshal(childTemplate(algs[ES256]))); got != child {
		t.Errorf("ES256 child template changed:\n%s", got)
	}
}

// refuseTestParms answers TPM2_TestParms with rc (or fails the transport with
// err), as a TPM lacking the tested curve or hash does.
type refuseTestParms struct {
	transport.TPMCloser
	rc  tpm2.TPMRC
	err error
}

func (r refuseTestParms) Send(cmd []byte) ([]byte, error) {
	if len(cmd) < 10 || tpm2.TPMCC(binary.BigEndian.Uint32(cmd[6:10])) != tpm2.TPMCCTestParms {
		return r.TPMCloser.Send(cmd)
	}
	if r.err != nil {
		return nil, r.err
	}
	rsp := []byte{0x80, 0x01, 0, 0, 0, 10, 0, 0, 0, 0} // TPM_ST_NO_SESSIONS, size 10
	binary.BigEndian.PutUint32(rsp[6:], uint32(r.rc))
	return rsp, nil
}

func TestSupports(t *testing.T) {
	k := newSim(t)
	for _, alg := range Algs {
		if ok, err := k.Supports(alg); !ok || err != nil {
			t.Errorf("simulator %v: %v, %v", alg, ok, err)
		}
	}
	if ok, err := k.Supports(Alg(-36)); ok || err != nil {
		t.Errorf("unknown algorithm: %v, %v", ok, err)
	}
}

// TestSupportsRefused uses a TPM that refuses the parameters (the simulator
// itself has P-384 and SHA-384).
func TestSupportsRefused(t *testing.T) {
	const param1 = 0x140 // format-1 error about parameter 1
	for _, tc := range []struct {
		name string
		rc   tpm2.TPMRC
		err  error
	}{
		{"no curve", tpm2.TPMRCCurve | param1, nil},
		{"no hash", tpm2.TPMRCHash | param1, nil},
		{"transport error", 0, errors.New("device gone")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := simulator.OpenSimulator()
			if err != nil {
				t.Fatal(err)
			}
			k := New(refuseTestParms{TPMCloser: s, rc: tc.rc, err: tc.err})
			defer k.Close()
			ok, err := k.Supports(ES384)
			if ok || (err != nil) != (tc.err != nil) {
				t.Fatalf("Supports = %v, %v", ok, err)
			}
		})
	}
}

func TestParseAlg(t *testing.T) {
	for _, alg := range Algs {
		if a, err := ParseAlg(alg.String()); err != nil || a != alg {
			t.Errorf("ParseAlg(%q) = %v, %v", alg.String(), a, err)
		}
	}
	for _, name := range []string{"", "ES256", "es512", "mldsa44"} {
		if _, err := ParseAlg(name); err == nil {
			t.Errorf("ParseAlg(%q) accepted", name)
		}
	}
}

func TestHMACDeterministic(t *testing.T) {
	k := newSim(t)
	a, err := k.HMAC([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := k.HMAC([]byte("x"))
	c, _ := k.HMAC([]byte("y"))
	if !bytes.Equal(a, b) || bytes.Equal(a, c) || len(a) != 32 {
		t.Fatalf("hmac a=%x b=%x c=%x", a, b, c)
	}
}

// TestRealTPM runs against /dev/tpmrm0 when TPMFIDO2_REAL_TPM=1.
func TestRealTPM(t *testing.T) {
	if os.Getenv("TPMFIDO2_REAL_TPM") != "1" {
		t.Skip("set TPMFIDO2_REAL_TPM=1")
	}
	k, err := Open("/dev/tpmrm0")
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	bind := sha256.Sum256([]byte("example.com"))
	msg := []byte("hello")
	for _, alg := range Algs {
		ok, err := k.Supports(alg)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			t.Logf("%v: not supported by this TPM (%s)", alg, alg.Description())
			continue
		}
		start := time.Now()
		id, pub, err := k.NewKey(alg, bind[:], 1)
		if err != nil {
			t.Fatalf("%v: %v", alg, err)
		}
		t.Logf("%v: NewKey %v, id len %d", alg, time.Since(start), len(id))
		start = time.Now()
		sig, err := k.Sign(id, bind[:], msg)
		if err != nil || !verify(alg, pub, msg, sig) {
			t.Fatalf("%v: sign: %v", alg, err)
		}
		t.Logf("%v: Sign %v", alg, time.Since(start))
	}
	if _, err := k.HMAC([]byte("x")); err != nil {
		t.Fatal(err)
	}
}
