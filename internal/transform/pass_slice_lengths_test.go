package transform

import (
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestSliceLengthsModule(t *testing.T) {
	const before = `define i64 @prog(i64 %n, i64 %m) {
entry:
  %slice.len = sub i64 %m, %n
  %slice.cap2 = sub i64 64, %n
  %slice.len3 = sub nsw i64 %m, %n
  %slice.maxcap = icmp ugt i64 %m, 64
  %x = sub i64 %m, %n
  ret i64 %x
}
`
	const after = `define i64 @prog(i64 %n, i64 %m) {
entry:
  %slice.len = sub nuw i64 %m, %n
  %slice.cap2 = sub nuw i64 64, %n
  %slice.len3 = sub nsw i64 %m, %n
  %slice.maxcap = icmp ugt i64 %m, 64
  %x = sub i64 %m, %n
  ret i64 %x
}
`
	m := mustParse(t, before)
	sliceLengthsModule(m)
	if got := ir.Serialize(m); got != after {
		t.Errorf("got:\n%s\nwant:\n%s", got, after)
	}
}
