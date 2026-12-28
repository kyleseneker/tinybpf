package transform

import (
	"fmt"
	"math"
	"math/big"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// TestWideProductsModule has opt compute what the stage makes of products of constants.
func TestWideProductsModule(t *testing.T) {
	// product returns the product of x and y, read as isSigned says.
	product := func(x, y uint64, isSigned bool) *big.Int {
		a, b := new(big.Int).SetUint64(x), new(big.Int).SetUint64(y)
		if isSigned {
			a, b = big.NewInt(int64(x)), big.NewInt(int64(y))
		}
		return a.Mul(a, b)
	}
	// from returns the 64 bits of v from the bit at.
	from := func(v *big.Int, at uint) uint64 {
		v = new(big.Int).Rsh(v, at)
		return v.And(v, new(big.Int).SetUint64(math.MaxUint64)).Uint64()
	}
	// checked is the body of a function that returns the product if it fits, and 12345 if not.
	const checked = "  %%c = call { i64, i1 } @llvm.%s.with.overflow.i64(i64 X, i64 Y)\n" +
		"  %%v = extractvalue { i64, i1 } %%c, 0\n  %%o = extractvalue { i64, i1 } %%c, 1\n" +
		"  %%r = select i1 %%o, i64 12345, i64 %%v\n"
	tests := []struct {
		name string
		body string // makes %r of X and Y
		want func(x, y uint64) uint64
	}{
		{
			name: "the low half of 128 bits",
			body: "  %a = zext i64 X to i128\n  %b = zext i64 Y to i128\n  %p = mul nuw i128 %a, %b\n" +
				"  %r = trunc i128 %p to i64\n",
			want: func(x, y uint64) uint64 { return x * y },
		},
		{
			name: "the high half of 128 bits",
			body: "  %a = zext i64 X to i128\n  %b = zext i64 Y to i128\n  %p = mul nuw i128 %a, %b\n" +
				"  %h = lshr i128 %p, 64\n  %r = trunc nuw i128 %h to i64\n",
			want: func(x, y uint64) uint64 { return from(product(x, y, false), 64) },
		},
		{
			name: "the high half of 128 bits, signed",
			body: "  %a = sext i64 X to i128\n  %b = sext i64 Y to i128\n  %p = mul nsw i128 %a, %b\n" +
				"  %h = lshr i128 %p, 64\n  %r = trunc i128 %h to i64\n",
			want: func(x, y uint64) uint64 { return from(product(x, y, true), 64) },
		},
		{
			name: "the upper bits of 65, as of the sum of a loop's counter",
			body: "  %a = zext i64 X to i65\n  %b = zext i64 Y to i65\n  %p = mul i65 %a, %b\n" +
				"  %h = lshr i65 %p, 1\n  %r = trunc i65 %h to i64\n",
			want: func(x, y uint64) uint64 {
				return from(product(x, y, false), 1)
			},
		},
		{
			name: "a check of an unsigned product",
			body: fmt.Sprintf(checked, "umul"),
			want: func(x, y uint64) uint64 {
				if p := product(x, y, false); p.IsUint64() {
					return x * y
				}
				return 12345
			},
		},
		{
			name: "a check of a signed product",
			body: fmt.Sprintf(checked, "smul"),
			want: func(x, y uint64) uint64 {
				if p := product(x, y, true); p.IsInt64() {
					return x * y
				}
				return 12345
			},
		},
	}
	values := []uint64{0, 1, 3, math.MaxUint32, 1<<32 + 5, 0x9e3779b97f4a7c15, math.MaxInt64, 1 << 63, math.MaxUint64 - 6, math.MaxUint64}
	opt := testOpt(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var src strings.Builder
			src.WriteString("declare { i64, i1 } @llvm.umul.with.overflow.i64(i64, i64)\n" +
				"declare { i64, i1 } @llvm.smul.with.overflow.i64(i64, i64)\n")
			for _, x := range values {
				for _, y := range values {
					body := strings.NewReplacer("X", fmt.Sprint(int64(x)), "Y", fmt.Sprint(int64(y))).Replace(tt.body)
					fmt.Fprintf(&src, "define i64 @p.%d.%d() {\nentry:\n%s  ret i64 %%r\n}\n", x, y, body)
				}
			}
			m := mustParse(t, src.String())
			wideProductsModule(m)
			out, err := opt(ir.Serialize(m), "-passes=instsimplify")
			if err != nil {
				t.Fatal(err)
			}
			got := make(map[string]string) // what each function returns
			for _, fn := range mustParse(t, out).Functions {
				got[fn.Name] = terminator(fn.Blocks[0]).Operands[0].Value
			}
			for _, x := range values {
				for _, y := range values {
					if name, want := fmt.Sprintf("p.%d.%d", x, y), fmt.Sprint(int64(tt.want(x, y))); got[name] != want {
						t.Errorf("%#x and %#x give %s, want %s", x, y, got[name], want)
					}
				}
			}
			for _, wide := range []string{" mul i128 ", " mul i65 ", "call { i64, i1 }"} {
				if strings.Contains(ir.Serialize(m), wide) {
					t.Errorf("a%sis left", wide)
				}
			}
		})
	}
}
