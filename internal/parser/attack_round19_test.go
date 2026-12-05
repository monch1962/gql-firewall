package parser

import "testing"

// ── R105: alias must not hide the field a name-based policy rule inspects ──
// CAPEC-676 / CWE-436: an attacker renames the field with an alias so the
// firewall's introspection deny and field blocklist — which match on
// field_paths — never see `__schema`, `__type` or `user.password`.
// Policy must reason about the field the server resolves, not the response key
// the client chose.

func hasPath(paths []string, want string) bool {
	for _, p := range paths {
		if p == want {
			return true
		}
	}
	return false
}

func TestAttack_AliasedIntrospectionFieldsRemainVisible(t *testing.T) {
	info, err := Parse(`{ s:__schema { types { name } } t:__type(name: "Query") { name } }`)
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	for _, want := range []string{"__schema", "__type"} {
		if !hasPath(info.FieldPaths, want) {
			t.Errorf("expected real field path %q in %v — an alias must not hide it", want, info.FieldPaths)
		}
	}
	for _, alias := range []string{"s", "t"} {
		if hasPath(info.FieldPaths, alias) {
			t.Errorf("field_paths must not contain the response alias %q: %v", alias, info.FieldPaths)
		}
	}
}

func TestAttack_AliasedBlocklistedPathRemainsVisible(t *testing.T) {
	info, err := Parse(`{ u:user { p:password } }`)
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if !hasPath(info.FieldPaths, "user.password") {
		t.Errorf("expected blocklist path %q in %v", "user.password", info.FieldPaths)
	}
	if hasPath(info.FieldPaths, "u.p") {
		t.Errorf("field_paths must not be built from aliases: %v", info.FieldPaths)
	}
}

// Aliases still consume AST nodes, so the wide-document budget must still
// charge them — dropping alias-based paths must not drop alias-based counting.
func TestAttack_AliasedFieldsStillCounted(t *testing.T) {
	info, err := Parse(`{ a:hello b:hello c:hello }`)
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if info.FieldCount != 3 {
		t.Errorf("expected 3 fields counted, got %d", info.FieldCount)
	}
}
