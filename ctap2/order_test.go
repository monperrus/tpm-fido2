package ctap2

import "testing"

// CTAP checks a request's parameters and options before its pinUvAuthParam
// (§6.1.2, §6.2.2).

// mcRequest is a makeCredential request for rpID listing algs.
func mcRequest(rpID string, algs ...int) map[int]any {
	params := make([]map[string]any, len(algs))
	for i, alg := range algs {
		params[i] = map[string]any{"type": "public-key", "alg": alg}
	}
	return map[int]any{
		1: cdh(),
		2: map[string]any{"id": rpID},
		3: map[string]any{"id": []byte("u"), "name": "u"},
		4: params,
	}
}

// gaRequest is a getAssertion request for rpID.
func gaRequest(rpID string) map[int]any {
	return map[int]any{1: rpID, 2: cdh()}
}

func TestRequestCheckedBeforePinUvAuth(t *testing.T) {
	e := newEnv(t)
	e.setPIN(2, "1234")
	if st, _ := e.token(2, "1234", permMC|permGA, "example.com"); st != 0 {
		t.Fatalf("token: %x", byte(st))
	}
	bad := make([]byte, 32) // does not verify against the token
	mc := func(opts map[string]bool, algs ...int) map[int]any {
		r := mcRequest("example.com", algs...)
		if opts != nil {
			r[7] = opts
		}
		r[8], r[9] = bad, 2
		return r
	}
	ga := func(opts map[string]bool) map[int]any {
		r := gaRequest("example.com")
		if opts != nil {
			r[5] = opts
		}
		r[6], r[7] = bad, 2
		return r
	}
	for _, tc := range []struct {
		name string
		cmd  byte
		req  map[int]any
		want Status
	}{
		{"makeCredential, no supported algorithm", cmdMakeCredential, mc(nil, -257), ErrUnsupportedAlgorithm},
		{"makeCredential, up=false", cmdMakeCredential, mc(map[string]bool{"up": false}, -7), ErrInvalidOption},
		{"makeCredential, otherwise valid", cmdMakeCredential, mc(nil, -7), ErrPINAuthInvalid},
		{"getAssertion, rk option", cmdGetAssertion, ga(map[string]bool{"rk": true}), ErrUnsupportedOption},
		{"getAssertion, otherwise valid", cmdGetAssertion, ga(nil), ErrPINAuthInvalid},
	} {
		if st, _ := e.call(tc.cmd, tc.req); st != tc.want {
			t.Errorf("%s: status %x, want %x", tc.name, byte(st), byte(tc.want))
		}
	}
}

func TestRejectedRequestLeavesTokenUnbound(t *testing.T) {
	e := newEnv(t)
	e.setPIN(2, "1234")
	// getPinToken: mc and ga permissions, no RP until the first use.
	pc := e.pinClient(2)
	m := e.must(cmdClientPIN, map[int]any{1: 2, 2: 5, 3: pc.ka, 6: pc.enc(t, pinHash("1234"))})
	tok, err := pc.p.decrypt(pc.shared, get[[]byte](t, m, 2))
	if err != nil {
		t.Fatal(err)
	}
	sign := func(r map[int]any, kCDH, kParam int) map[int]any {
		r[kParam], r[kParam+1] = pinProtocols[2].authenticate(tok, r[kCDH].([]byte)), 2
		return r
	}

	if st, _ := e.call(cmdMakeCredential, sign(mcRequest("example.com", -257), 1, 8)); st != ErrUnsupportedAlgorithm {
		t.Fatalf("makeCredential: %x", byte(st))
	}
	ga := gaRequest("example.com")
	ga[5] = map[string]bool{"rk": true}
	if st, _ := e.call(cmdGetAssertion, sign(ga, 2, 6)); st != ErrUnsupportedOption {
		t.Fatalf("getAssertion: %x", byte(st))
	}
	// Neither rejected request tied the token to example.com.
	if st, ad, _ := e.makeCredential(mcOpts{rp: "other.org", user: "a", rk: true, token: tok, proto: 2}); st != 0 || ad.flags&flagUV == 0 {
		t.Fatalf("other.org with the same token: %x", byte(st))
	}
}
