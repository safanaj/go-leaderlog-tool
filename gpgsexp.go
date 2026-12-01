// Parser for GnuPG canonical S-expressions — the format gpg-agent returns
// for READKEY / EXPORT_KEY. Stdlib only.
//
// The wire format (verified against a live gpg-agent 2.4.7):
//
//	list      := '(' item* ')'
//	item      := list | atom
//	atom      := canonical | hex | quoted
//	canonical := <decimal-length> ':' <exactly that many RAW bytes>
//	hex       := '#' <hex digits, case-insensitive> '#'
//	quoted    := '"' <text with escapes> '"'
//
// Canonical atoms are length-governed: the payload may contain ANY byte
// (NUL, high-bit, '(' ')' '#', '"') with no escaping; a token such as
// 11:private-key is just the atom '11:' + 11 raw bytes. The hex and quoted
// forms come from GnuPG's "advanced" syntax; they are accepted here for
// robustness, as is whitespace between tokens.
//
// gpg-agent pads S-expressions it exports with trailing zero bytes up to a
// 64-bit multiple (make_canon_sexp_pad). parseCanonicalSexp therefore
// stops at the ')' that closes the root list and ignores every byte after
// it. Atom payloads are copied out of the input, so parsed nodes never
// alias the caller's buffer.

package main

import (
	"errors"
	"fmt"
)

// sexpNode is one node of a parsed S-expression: either a list or an atom.
type sexpNode struct {
	isList bool
	items  []*sexpNode // valid when isList
	data   []byte      // valid when !isList
}

// maxAtomLen bounds the atom length the parser accepts, so that a corrupt
// length field cannot trigger an absurd allocation.
const maxAtomLen = 1 << 30

// parseCanonicalSexp parses a canonical (or advanced) GnuPG S-expression
// and returns the root list node. Bytes after the closing ')' of the root
// list — gpg-agent's zero padding or any other trailing junk — are ignored.
func parseCanonicalSexp(data []byte) (*sexpNode, error) {
	p := &sexpParser{data: data}
	p.skipSpace()
	root, err := p.parseNode()
	if err != nil {
		return nil, err
	}
	if !root.isList {
		return nil, fmt.Errorf("gpgsexp: root of S-expression must be a list, got an atom of %d bytes", len(root.data))
	}
	return root, nil
}

// list returns the i-th item of n as a list. ok is false when n is not a
// list, when i is out of range, or when the i-th item is an atom.
func (n *sexpNode) list(i int) (*sexpNode, bool) {
	if n == nil || !n.isList || i < 0 || i >= len(n.items) {
		return nil, false
	}
	if item := n.items[i]; item.isList {
		return item, true
	}
	return nil, false
}

// atom returns the raw bytes of the i-th item of n when it is an atom. ok
// is false when n is not a list, when i is out of range, or when the i-th
// item is a list. The result aliases the node's storage: do not modify it.
func (n *sexpNode) atom(i int) ([]byte, bool) {
	if n == nil || !n.isList || i < 0 || i >= len(n.items) {
		return nil, false
	}
	if item := n.items[i]; !item.isList {
		return item.data, true
	}
	return nil, false
}

// findList returns the first child of n that is a list whose first atom
// equals name (e.g. "ecc", "rsa"); nil if there is none.
func (n *sexpNode) findList(name string) *sexpNode {
	if n == nil || !n.isList {
		return nil
	}
	for _, item := range n.items {
		if !item.isList || len(item.items) == 0 || item.items[0].isList {
			continue
		}
		if string(item.items[0].data) == name {
			return item
		}
	}
	return nil
}

// value returns the atom that follows the name atom in a child list named
// name: for (3:ecc(5:curve10:NIST P-256)(1:q65:<65 raw>)) the node for
// "ecc" yields value("curve") == "NIST P-256", value("q") == 65 raw bytes.
func (n *sexpNode) value(name string) ([]byte, bool) {
	if n == nil || !n.isList {
		return nil, false
	}
	for _, item := range n.items {
		if !item.isList || len(item.items) < 2 || item.items[0].isList {
			continue
		}
		if string(item.items[0].data) != name {
			continue
		}
		if v := item.items[1]; !v.isList {
			return v.data, true
		}
	}
	return nil, false
}

// sexpParser walks the input buffer.
type sexpParser struct {
	data []byte
	pos  int
}

// parseNode parses one list or atom at p.pos.
func (p *sexpParser) parseNode() (*sexpNode, error) {
	if p.pos >= len(p.data) {
		return nil, errors.New("gpgsexp: unexpected end of input")
	}
	c := p.data[p.pos]
	switch {
	case c == '(':
		return p.parseList()
	case c == '#':
		return p.parseHexAtom()
	case c == '"':
		return p.parseQuotedAtom()
	case isDigit(c):
		return p.parseCanonAtom()
	default:
		return nil, fmt.Errorf("gpgsexp: unexpected character %q at offset %d", c, p.pos)
	}
}

// parseList parses '(' item* ')'.
func (p *sexpParser) parseList() (*sexpNode, error) {
	p.pos++ // consume '('
	n := &sexpNode{isList: true}
	for {
		p.skipSpace()
		if p.pos >= len(p.data) {
			return nil, errors.New("gpgsexp: unbalanced parentheses: missing ')'")
		}
		if p.data[p.pos] == ')' {
			p.pos++
			return n, nil
		}
		item, err := p.parseNode()
		if err != nil {
			return nil, err
		}
		n.items = append(n.items, item)
	}
}

// parseCanonAtom parses '<decimal-length>:' followed by exactly that many
// raw bytes. The payload may contain any byte value (NUL, parens, quotes,
// high bits): the declared length governs.
func (p *sexpParser) parseCanonAtom() (*sexpNode, error) {
	start := p.pos
	var length uint64
	for p.pos < len(p.data) && isDigit(p.data[p.pos]) {
		length = length*10 + uint64(p.data[p.pos]-'0')
		if length > maxAtomLen {
			return nil, fmt.Errorf("gpgsexp: atom length at offset %d is too large (%d)", start, length)
		}
		p.pos++
	}
	if p.pos >= len(p.data) || p.data[p.pos] != ':' {
		return nil, fmt.Errorf("gpgsexp: expected ':' after atom length at offset %d", start)
	}
	p.pos++ // consume ':'
	if avail := uint64(len(p.data) - p.pos); avail < length {
		return nil, fmt.Errorf("gpgsexp: truncated atom at offset %d: declared %d bytes, only %d available", start, length, avail)
	}
	end := p.pos + int(length)
	atom := make([]byte, int(length)) // copy: nodes must not alias the input
	copy(atom, p.data[p.pos:end])
	p.pos = end
	return &sexpNode{data: atom}, nil
}

// parseHexAtom parses '#' <hex digits> '#' (case-insensitive). Advanced
// syntax, accepted for robustness.
func (p *sexpParser) parseHexAtom() (*sexpNode, error) {
	start := p.pos
	end := -1 // index of the closing '#'
	for i := p.pos + 1; i < len(p.data); i++ {
		if p.data[i] == '#' {
			end = i
			break
		}
	}
	if end < 0 {
		return nil, fmt.Errorf("gpgsexp: unterminated hex atom at offset %d", start)
	}
	digits := p.data[start+1 : end]
	if len(digits)%2 != 0 {
		return nil, fmt.Errorf("gpgsexp: hex atom at offset %d has an odd number of digits (%d)", start, len(digits))
	}
	atom := make([]byte, len(digits)/2)
	for i := 0; i < len(digits); i += 2 {
		hi, okHi := hexNibble(digits[i])
		lo, okLo := hexNibble(digits[i+1])
		if !okHi || !okLo {
			return nil, fmt.Errorf("gpgsexp: invalid hex digit %q in atom at offset %d", digits[i], start)
		}
		atom[i/2] = hi<<4 | lo
	}
	p.pos = end + 1
	return &sexpNode{data: atom}, nil
}

// parseQuotedAtom parses '"' ... '"' with backslash escapes (\n \t \r \b
// \f \v \" \\ \xNN). Advanced syntax, accepted for robustness.
func (p *sexpParser) parseQuotedAtom() (*sexpNode, error) {
	start := p.pos
	p.pos++ // consume opening '"'
	var atom []byte
	for {
		if p.pos >= len(p.data) {
			return nil, fmt.Errorf("gpgsexp: unterminated quoted string at offset %d", start)
		}
		c := p.data[p.pos]
		if c == '"' {
			p.pos++
			return &sexpNode{data: atom}, nil
		}
		if c != '\\' {
			atom = append(atom, c)
			p.pos++
			continue
		}
		// Escape sequence: the backslash is at p.pos.
		if p.pos+1 >= len(p.data) {
			return nil, fmt.Errorf("gpgsexp: unterminated escape in quoted string at offset %d", start)
		}
		switch p.data[p.pos+1] {
		case 'b':
			atom = append(atom, '\b')
			p.pos += 2
		case 'f':
			atom = append(atom, '\f')
			p.pos += 2
		case 'n':
			atom = append(atom, '\n')
			p.pos += 2
		case 'r':
			atom = append(atom, '\r')
			p.pos += 2
		case 't':
			atom = append(atom, '\t')
			p.pos += 2
		case 'v':
			atom = append(atom, '\v')
			p.pos += 2
		case '\\':
			atom = append(atom, '\\')
			p.pos += 2
		case '"':
			atom = append(atom, '"')
			p.pos += 2
		case 'x':
			// \xNN: exactly two hex digits.
			if p.pos+4 > len(p.data) {
				return nil, fmt.Errorf("gpgsexp: truncated \\x escape in quoted string at offset %d", start)
			}
			hi, okHi := hexNibble(p.data[p.pos+2])
			lo, okLo := hexNibble(p.data[p.pos+3])
			if !okHi || !okLo {
				return nil, fmt.Errorf("gpgsexp: invalid \\x escape in quoted string at offset %d", start)
			}
			atom = append(atom, hi<<4|lo)
			p.pos += 4
		default:
			return nil, fmt.Errorf("gpgsexp: invalid escape \\%q in quoted string at offset %d", p.data[p.pos+1], start)
		}
	}
}

// skipSpace skips whitespace between tokens (tolerated, never required).
// NUL is deliberately NOT whitespace: zero padding is only legal after the
// root list has closed.
func (p *sexpParser) skipSpace() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\r', '\n':
			p.pos++
		default:
			return
		}
	}
}

func isDigit(c byte) bool {
	return '0' <= c && c <= '9'
}

// hexNibble decodes one hex digit, case-insensitively.
func hexNibble(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}
