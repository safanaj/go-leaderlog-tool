package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

// mustHexSexp decodes a hex literal, failing the test on a typo.
func mustHexSexp(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex literal %q: %v", s, err)
	}
	return b
}

// Vector 1: gpg-agent EXPORT_KEY shape for a NIST P-256 key: the sexp
// followed by 8 zero pad bytes (gpg-agent's make_canon_sexp_pad pads the
// exported S-expression with trailing NULs to a 64-bit multiple; the
// parser must stop at the end of the root list and ignore them).
func TestParseECCPrivateKeyWithPad(t *testing.T) {
	q := mustHexSexp(t, "04"+strings.Repeat("11", 32)+strings.Repeat("22", 32)) // 04 || 32×0x11 || 32×0x22
	d := mustHexSexp(t, strings.Repeat("ab", 32))                               // 32×0xAB
	sexp := fmt.Sprintf("(11:private-key(3:ecc(5:curve10:NIST P-256)(1:q65:%s)(1:d32:%s)))", q, d)
	if len(sexp) != 158 {
		t.Fatalf("vector 1 sexp is %d bytes, want 158", len(sexp))
	}
	padded := append([]byte(sexp), make([]byte, 8)...) // 8 trailing zero pad bytes

	root, err := parseCanonicalSexp(padded)
	if err != nil {
		t.Fatalf("parseCanonicalSexp(padded): %v (the 8 trailing zero bytes must be ignored)", err)
	}

	if got, ok := root.atom(0); !ok || string(got) != "private-key" {
		t.Errorf("root.atom(0) = %q, %v; want %q, true", got, ok, "private-key")
	}
	ecc := root.findList("ecc")
	if ecc == nil {
		t.Fatal(`root.findList("ecc") = nil, want the (3:ecc ...) list`)
	}
	if got, ok := ecc.value("curve"); !ok || string(got) != "NIST P-256" {
		t.Errorf(`ecc.value("curve") = %q, %v; want "NIST P-256", true`, got, ok)
	}

	gotQ, ok := ecc.value("q")
	if !ok {
		t.Fatal(`ecc.value("q") not found`)
	}
	if len(gotQ) != 65 || gotQ[0] != 0x04 {
		t.Errorf("ecc.value(\"q\"): len = %d, first byte = 0x%02x; want 65, 0x04", len(gotQ), gotQ[0])
	}
	if !bytes.Equal(gotQ, q) {
		t.Errorf("ecc.value(\"q\") = %x; want %x", gotQ, q)
	}
	if got, ok := ecc.value("d"); !ok || !bytes.Equal(got, d) {
		t.Errorf("ecc.value(\"d\") = %x, %v; want %x, true", got, ok, d)
	}

	// The padded input parses exactly like the bare sexp: the trailing
	// zeros were ignored.
	bare, err := parseCanonicalSexp([]byte(sexp))
	if err != nil {
		t.Fatalf("parseCanonicalSexp(bare): %v", err)
	}
	if len(bare.items) != len(root.items) {
		t.Errorf("padded root has %d items, bare root has %d", len(root.items), len(bare.items))
	}

	// Accessor sanity on the same tree.
	if l, ok := root.list(1); !ok || l != ecc {
		t.Error(`root.list(1) did not return the same node as root.findList("ecc")`)
	}
	if _, ok := root.atom(1); ok {
		t.Error("root.atom(1) succeeded; want false (item 1 is a list)")
	}
	if _, ok := root.list(0); ok {
		t.Error("root.list(0) succeeded; want false (item 0 is an atom)")
	}
	if _, ok := root.value("rsa"); ok {
		t.Error(`root.value("rsa") succeeded; want false`)
	}
}

// Vector 2: gpg-agent READKEY public-key shape, no padding.
func TestParseECCPublicKey(t *testing.T) {
	q := mustHexSexp(t, "04"+strings.Repeat("11", 32)+strings.Repeat("22", 32))
	sexp := fmt.Sprintf("(10:public-key(3:ecc(5:curve10:NIST P-256)(1:q65:%s)))", q)

	root, err := parseCanonicalSexp([]byte(sexp))
	if err != nil {
		t.Fatalf("parseCanonicalSexp: %v", err)
	}
	if got, ok := root.atom(0); !ok || string(got) != "public-key" {
		t.Errorf("root.atom(0) = %q, %v; want %q, true", got, ok, "public-key")
	}
	ecc := root.findList("ecc")
	if ecc == nil {
		t.Fatal(`root.findList("ecc") = nil`)
	}
	if got, ok := ecc.value("curve"); !ok || string(got) != "NIST P-256" {
		t.Errorf(`ecc.value("curve") = %q, %v; want "NIST P-256", true`, got, ok)
	}
	if got, ok := ecc.value("q"); !ok || !bytes.Equal(got, q) {
		t.Errorf("ecc.value(\"q\") = %x, %v; want %x, true", got, ok, q)
	}
	if _, ok := ecc.value("d"); ok {
		t.Error(`ecc.value("d") succeeded on a public key; want not found`)
	}
}

// Vector 3: RSA-shaped sexp.
func TestParseRSAKey(t *testing.T) {
	n := mustHexSexp(t, "deadbeef")
	e := mustHexSexp(t, "01")
	d := mustHexSexp(t, "0badc0de")
	sexp := fmt.Sprintf("(11:private-key(3:rsa(1:n4:%s)(1:e1:%s)(1:d4:%s)))", n, e, d)

	root, err := parseCanonicalSexp([]byte(sexp))
	if err != nil {
		t.Fatalf("parseCanonicalSexp: %v", err)
	}
	if got, ok := root.atom(0); !ok || string(got) != "private-key" {
		t.Errorf("root.atom(0) = %q, %v; want %q, true", got, ok, "private-key")
	}
	rsa := root.findList("rsa")
	if rsa == nil {
		t.Fatal(`root.findList("rsa") = nil`)
	}
	if got, ok := rsa.value("n"); !ok || !bytes.Equal(got, n) {
		t.Errorf("rsa.value(\"n\") = %x, %v; want %x, true", got, ok, n)
	}
	if got, ok := rsa.value("e"); !ok || !bytes.Equal(got, e) {
		t.Errorf("rsa.value(\"e\") = %x, %v; want %x, true", got, ok, e)
	}
	if got, ok := rsa.value("d"); !ok || !bytes.Equal(got, d) {
		t.Errorf("rsa.value(\"d\") = %x, %v; want %x, true", got, ok, d)
	}
}

// Vector 4: hex atoms ('#' hex '#', case-insensitive).
func TestParseHexAtoms(t *testing.T) {
	root, err := parseCanonicalSexp([]byte(`(3:ecc(5:curve10:NIST P-256)(1:q#04FF#))`))
	if err != nil {
		t.Fatalf("parseCanonicalSexp: %v", err)
	}
	if got, ok := root.atom(0); !ok || string(got) != "ecc" {
		t.Errorf(`root.atom(0) = %q, %v; want "ecc", true`, got, ok)
	}
	if got, ok := root.value("curve"); !ok || string(got) != "NIST P-256" {
		t.Errorf(`root.value("curve") = %q, %v; want "NIST P-256", true`, got, ok)
	}
	if got, ok := root.value("q"); !ok || !bytes.Equal(got, mustHexSexp(t, "04ff")) {
		t.Errorf(`root.value("q") = %x, %v; want 04 ff, true`, got, ok)
	}

	// Lower-case and mixed-case hex digits.
	for _, tc := range []struct {
		in   string
		want string
	}{
		{`(1:q#ab#)`, "ab"},
		{`(1:q#AbCd#)`, "abcd"},
	} {
		r, err := parseCanonicalSexp([]byte(tc.in))
		if err != nil {
			t.Fatalf("parseCanonicalSexp(%q): %v", tc.in, err)
		}
		if got, ok := r.atom(0); !ok || string(got) != "q" {
			t.Errorf("atom(0) of %q = %q, %v; want %q, true", tc.in, got, ok, "q")
		}
		if got, ok := r.atom(1); !ok || !bytes.Equal(got, mustHexSexp(t, tc.want)) {
			t.Errorf("atom(1) of %q = %x, %v; want %s, true", tc.in, got, ok, tc.want)
		}
	}
}

// Vector 5: quoted-string atoms, with escapes.
func TestParseQuotedAtom(t *testing.T) {
	root, err := parseCanonicalSexp([]byte(`(5:label"hello world")`))
	if err != nil {
		t.Fatalf("parseCanonicalSexp: %v", err)
	}
	if got, ok := root.atom(0); !ok || string(got) != "label" {
		t.Errorf(`root.atom(0) = %q, %v; want "label", true`, got, ok)
	}
	if got, ok := root.atom(1); !ok || string(got) != "hello world" {
		t.Errorf(`root.atom(1) = %q, %v; want "hello world", true`, got, ok)
	}

	// Escapes: \n \t \" \\ \xNN.
	esc, err := parseCanonicalSexp([]byte(`(1:x"\n\t\"\\\x41")`))
	if err != nil {
		t.Fatalf("parseCanonicalSexp: %v", err)
	}
	want := []byte{'\n', '\t', '"', '\\', 0x41}
	if got, ok := esc.atom(1); !ok || !bytes.Equal(got, want) {
		t.Errorf("esc.atom(1) = %x, %v; want %x, true", got, ok, want)
	}

	// Same atom reachable through a root with a (5:label ...) child list
	// (with an advanced-format space between tokens).
	wrap, err := parseCanonicalSexp([]byte(`(3:key(5:label "hello world"))`))
	if err != nil {
		t.Fatalf("parseCanonicalSexp: %v", err)
	}
	if got, ok := wrap.value("label"); !ok || string(got) != "hello world" {
		t.Errorf(`wrap.value("label") = %q, %v; want "hello world", true`, got, ok)
	}
	if l := wrap.findList("label"); l == nil {
		t.Error(`wrap.findList("label") = nil`)
	} else if got, ok := l.atom(1); !ok || string(got) != "hello world" {
		t.Errorf(`label list atom(1) = %q, %v; want "hello world", true`, got, ok)
	}
}

// Vector 6: malformed inputs must error. Note in particular that trailing
// junk only becomes an error when the root list itself is incomplete.
func TestParseErrors(t *testing.T) {
	tests := []struct {
		name string
		in   []byte
	}{
		{"empty input", []byte("")},
		{"whitespace only", []byte(" \t\n\r")},
		{"not starting with '(' (junk)", []byte("zzz(")},
		{"not starting with '(' (close paren)", []byte(")(1:a)")},
		{"root is a canonical atom", []byte("11:private-key")},
		{"root is a hex atom", []byte("#04FF#")},
		{"root is a quoted atom", []byte(`"private key"`)},
		{"truncated atom: declared 65, given 2", []byte("(1:q65:AB)")},
		{"unbalanced parens", []byte("(3:ecc(1:q1:A)")},
		{"incomplete root + zero padding", append([]byte("(3:ecc(1:q1:A)"), 0, 0, 0, 0, 0, 0, 0, 0)},
		{"incomplete root + junk", append([]byte("(3:ecc(1:q1:A)"), 'J', 'U', 'N', 'K')},
		{"missing ':' after length", []byte("(1q1:A)")},
		{"atom data missing entirely", []byte("(65:")},
		{"unterminated hex atom", []byte("(1:q#04FF)")},
		{"odd hex digit count", []byte("(1:q#04F#)")},
		{"invalid hex digit", []byte("(1:q#0G#)")},
		{"unterminated quoted string", []byte(`(5:label"hello`)},
		{"invalid escape", []byte(`(5:label"hel\lo")`)},
		{"truncated \\x escape", []byte(`(1:x"\x4`)},
		{"invalid \\x escape", []byte(`(1:x"\xZZ"`)},
	}
	for _, tt := range tests {
		if _, err := parseCanonicalSexp(tt.in); err == nil {
			t.Errorf("%s: parseCanonicalSexp(%q) succeeded; want error", tt.name, tt.in)
		}
	}
	if _, err := parseCanonicalSexp(nil); err == nil {
		t.Error("parseCanonicalSexp(nil) succeeded; want error")
	}
}

// Once the root list is closed, any trailing bytes (zero padding or plain
// junk) are ignored.
func TestTrailingBytesIgnored(t *testing.T) {
	inputs := [][]byte{
		append([]byte("(1:a)"), 0, 0, 0, 0, 0, 0, 0, 0),           // zero padding
		append([]byte("(1:a)"), 'j', 'u', 'n', 'k', '!', 0, 0xff), // junk
		[]byte("(1:a)(2:bc)"),                                     // a second complete sexp is trailing junk too
	}
	for _, in := range inputs {
		root, err := parseCanonicalSexp(in)
		if err != nil {
			t.Fatalf("parseCanonicalSexp(%q) = %v; want success", in, err)
		}
		if got, ok := root.atom(0); !ok || string(got) != "a" {
			t.Errorf("root.atom(0) = %q, %v; want \"a\", true", got, ok)
		}
		if len(root.items) != 1 {
			t.Errorf("len(root.items) = %d; want 1", len(root.items))
		}
	}
}

// Canonical atoms are length-governed: NUL, high-bit, parens, '#', '"'
// inside the declared length are raw data, not syntax.
func TestAtomRawBytes(t *testing.T) {
	in := append([]byte("(1:a4:"), 0x00, 0xff, '(', ')', ')')
	root, err := parseCanonicalSexp(in)
	if err != nil {
		t.Fatalf("parseCanonicalSexp: %v", err)
	}
	want := []byte{0x00, 0xff, '(', ')'}
	if got, ok := root.atom(1); !ok || !bytes.Equal(got, want) {
		t.Errorf("root.atom(1) = %x, %v; want %x, true", got, ok, want)
	}

	// '(' ')' '#' as raw payload: the length governs, the parens do not nest.
	root2, err := parseCanonicalSexp([]byte("(1:a3:()#)"))
	if err != nil {
		t.Fatalf("parseCanonicalSexp: %v", err)
	}
	if got, ok := root2.atom(1); !ok || string(got) != "()#" {
		t.Errorf(`root2.atom(1) = %q, %v; want "()#", true`, got, ok)
	}

	// Zero-length atom and empty lists.
	root3, err := parseCanonicalSexp([]byte("(1:a0:)"))
	if err != nil {
		t.Fatalf("parseCanonicalSexp: %v", err)
	}
	if got, ok := root3.atom(1); !ok || len(got) != 0 {
		t.Errorf("root3.atom(1) = %x, %v; want an empty atom, true", got, ok)
	}
	root4, err := parseCanonicalSexp([]byte("(1:a())"))
	if err != nil {
		t.Fatalf("parseCanonicalSexp: %v", err)
	}
	if l, ok := root4.list(1); !ok || len(l.items) != 0 {
		t.Errorf("root4.list(1): got %v, %v; want an empty list, true", l, ok)
	}
	root5, err := parseCanonicalSexp([]byte("()"))
	if err != nil {
		t.Fatalf("parseCanonicalSexp: %v", err)
	}
	if len(root5.items) != 0 {
		t.Errorf("len(root5.items) = %d; want 0", len(root5.items))
	}
}

// Accessor edge cases: out-of-range, wrong kind, unknown names, atom and
// nil receivers, first-match-wins.
func TestAccessorEdges(t *testing.T) {
	root, err := parseCanonicalSexp([]byte("(1:a(1:b1:c)(1:b1:d))"))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := root.atom(3); ok {
		t.Error("root.atom(3) succeeded; want out of range")
	}
	if _, ok := root.list(-1); ok {
		t.Error("root.list(-1) succeeded; want out of range")
	}
	if _, ok := root.list(0); ok {
		t.Error("root.list(0) succeeded; want false (item 0 is an atom)")
	}
	if _, ok := root.atom(1); ok {
		t.Error("root.atom(1) succeeded; want false (item 1 is a list)")
	}
	if root.findList("nope") != nil {
		t.Error(`root.findList("nope") != nil`)
	}
	if _, ok := root.value("nope"); ok {
		t.Error(`root.value("nope") succeeded; want false`)
	}
	if got, ok := root.value("b"); !ok || string(got) != "c" {
		t.Errorf(`root.value("b") = %q, %v; want "c" (first match), true`, got, ok)
	}
	first, ok := root.list(1)
	if !ok {
		t.Fatal("root.list(1) failed")
	}
	if root.findList("b") != first {
		t.Error(`root.findList("b") did not return the first matching list`)
	}

	// A child list whose second item is a list yields no value.
	odd, err := parseCanonicalSexp([]byte("(3:ecc(1:q(1:a)))"))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := odd.value("q"); ok {
		t.Error(`odd.value("q") succeeded; want false (second item is a list)`)
	}

	// Accessors on an atom node.
	atomNode := &sexpNode{data: []byte("atom")}
	if l, ok := atomNode.list(0); l != nil || ok {
		t.Error("atomNode.list(0) succeeded; want nil, false")
	}
	if b, ok := atomNode.atom(0); b != nil || ok {
		t.Error("atomNode.atom(0) succeeded; want nil, false")
	}
	if atomNode.findList("x") != nil {
		t.Error(`atomNode.findList("x") != nil`)
	}
	if b, ok := atomNode.value("x"); b != nil || ok {
		t.Error("atomNode.value(\"x\") succeeded; want nil, false")
	}

	// Accessors on a nil node.
	var nilNode *sexpNode
	if l, ok := nilNode.list(0); l != nil || ok {
		t.Error("nilNode.list(0) succeeded; want nil, false")
	}
	if b, ok := nilNode.atom(0); b != nil || ok {
		t.Error("nilNode.atom(0) succeeded; want nil, false")
	}
	if nilNode.findList("x") != nil {
		t.Error(`nilNode.findList("x") != nil`)
	}
	if b, ok := nilNode.value("x"); b != nil || ok {
		t.Error("nilNode.value(\"x\") succeeded; want nil, false")
	}
}
