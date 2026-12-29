// Package shared holds functions in the Go that a program can use. The programs in testdata/kernel run them in the kernel,
// and their test runs them too, for a program to give what Go does. Each reads and writes two records, for any k and n.
package shared

import (
	"bytes"
	"encoding/binary"
	"math"
	"math/bits"
	"strings"
	"sync/atomic"
	"time"
)

// Record is what the functions read and write. It has no padding, so that a loader can set it whole.
type Record struct {
	Line  [64]byte // text
	Data  [64]byte
	Path  [300]byte
	MAC   [6]byte
	Odd   [13]byte
	Kind  uint8
	Words [16]uint32
	Longs [8]uint64
	Key   Key
}

// Address is the address of a socket: of an Internet one, as a context holds it, in network byte order, where an IPv4
// address is one word; or of a Unix one, in Linux's abstract namespace, where a path starts with a zero byte.
type Address struct {
	IP   [4]uint32
	Port uint32
	Path [16]byte
}

// Key is a struct whose fields are not all aligned to its size.
type Key struct {
	ID   uint32
	MAC  [6]byte
	Port uint16
	IP   [16]byte
	Next uint32
}

// point is what the functions that allocate allocate.
type point struct{ x, y uint64 }

// node is an element of a list.
type node struct {
	value uint64
	next  *node
}

// bit returns 1<<n if b is true, and 0 otherwise.
func bit(b bool, n uint32) uint32 {
	if b {
		return 1 << n
	}
	return 0
}

// ArrayIndex writes a local array at an index that a mask bounds, and reads it in words.
func ArrayIndex(in, out *Record, k, n uint32) uint32 {
	buf := in.Data
	buf[n&31+5] = byte(k)
	out.Data = buf
	return uint32(buf[k&63])
}

// ArraySmallIndex writes a local array at indices below its alignment.
func ArraySmallIndex(_, out *Record, k, n uint32) uint32 {
	var buf [64]byte
	buf[n&7] = byte(k)
	buf[k&7+9]++
	out.Data = buf
	return uint32(buf[k&7])
}

// ArrayChecked writes a local array at an index that a comparison bounds.
func ArrayChecked(_, out *Record, k, n uint32) uint32 {
	var buf [64]byte
	if n < 64 {
		buf[n] = byte(k)
	}
	out.Data = buf
	return uint32(buf[63])
}

// ArrayDigits writes a number to a local array after some text.
func ArrayDigits(_, out *Record, k, n uint32) uint32 {
	var buf [64]byte
	at := copy(buf[:], "n=")
	for v := n*1000 + k; at < 8; v /= 10 {
		buf[at] = '0' + byte(v%10)
		at++
		if v < 10 {
			break
		}
	}
	out.Data = buf
	return uint32(at)
}

// ArrayOdd writes a local array of a size that is not a multiple of a word's.
func ArrayOdd(_, out *Record, k, n uint32) uint32 {
	var buf [13]byte
	buf[min(n, 12)] = 1
	buf[k&7+2]++
	out.Odd = buf
	return uint32(buf[12])
}

// ArrayGrid counts in a local array of arrays.
func ArrayGrid(_, out *Record, k, n uint32) uint32 {
	var grid [4][4]uint32
	grid[k&3][n&3]++
	grid[n&3][k&1+1] += 5
	for i := range out.Words {
		out.Words[i] = grid[i/4][i%4]
	}
	return grid[0][0]
}

// ArrayField writes an array that is a field of a local struct, and the fields around it.
func ArrayField(_, out *Record, k, n uint32) uint32 {
	key := Key{ID: k, Port: uint16(min(n, 15))}
	key.IP[key.Port] = 1
	key.IP[k&7+1] = 2
	key.Next = uint32(key.Port)
	out.Key = key
	return uint32(key.IP[0])
}

// ArrayWords writes words to a local array at indices that are not multiples of their sizes.
func ArrayWords(in, out *Record, k, n uint32) uint32 {
	var buf [64]byte
	copy(buf[n&31:][:8], in.Path[k&7:])
	copy(buf[k&15+40:][:4], in.Data[n&31:])
	out.Data = buf
	return uint32(buf[n&31])
}

// IndexRemainder indexes arrays by remainders, whose checks the compiler drops, as they always pass.
func IndexRemainder(in, out *Record, k, n uint32) uint32 {
	var buf [10]byte
	buf[k%10] = 1
	buf[n%10] += 2
	out.Words[n%13]++
	out.Data[in.Longs[k&7]%63]++
	return uint32(buf[3]) | uint32(in.Odd[in.Data[n&63]%13])<<8
}

// IndexSigned indexes an array by remainders of numbers that may be negative.
func IndexSigned(in, _ *Record, k, n uint32) uint32 {
	from := (int32(n) - 30) % 13
	if from < 0 {
		from += 13
	}
	size := int32(in.Words[n&15]*k) % 13
	if size < 0 {
		size = -size
	}
	return uint32(in.Odd[from]) | uint32(in.Odd[size])<<8
}

// IndexDigits writes a number with a string of digits.
func IndexDigits(_, out *Record, k, n uint32) uint32 {
	const digits = "0123456789"
	v := n*10 + k
	out.Line[0], out.Line[1], out.Line[2] = digits[v/100%10], digits[v/10%10], digits[v%10]
	return v
}

// IndexQuotient indexes arrays by quotients of limited numbers.
func IndexQuotient(in, out *Record, k, n uint32) uint32 {
	if n < 70 {
		out.Odd[n/7]++
	}
	v := in.Longs[k&7] * uint64(n)
	if v%1000 < 600 {
		out.Data[v%1000/10]++
	}
	return uint32(in.Path[v/(1<<64/300+1)])
}

// IndexBits counts in histograms of powers of two.
func IndexBits(in, out *Record, k, n uint32) uint32 {
	v := in.Longs[k&7] * uint64(n)
	if v != 0 {
		out.Data[63-bits.LeadingZeros64(v)]++
	}
	return uint32(in.Path[bits.Len64(v)]) | uint32(in.Path[bits.OnesCount32(n*k)])<<8 |
		uint32(in.Path[bits.TrailingZeros32(n)])<<16
}

// IndexFromEnd indexes arrays from their ends.
func IndexFromEnd(in, out *Record, k, n uint32) uint32 {
	var buf [40]uint32
	var text [130]byte
	buf[39-in.Longs[n&7]&31] = n
	text[129-in.Data[n&63]&63] = byte(k) + 1
	copy(out.Path[:], text[:])
	return in.Words[15-uint64(k&7)] + buf[39-uint64(n&31)]
}

// IndexNarrow indexes arrays by 8- and 16-bit results of arithmetic that comparisons bound.
func IndexNarrow(in, out *Record, k, n uint32) uint32 {
	var buf [64]byte
	if i := uint8(n * 3); i < 64 {
		buf[63-i] = byte(k) + 1
	}
	out.Data = buf
	if i := int8(n*5 + k); i > 3 && i < 40 {
		out.Line[i]++
	}
	if c := uint8(n * 7); c >= '0' && c <= '9' {
		out.Line[c]++
	}
	i := in.Key.Port + uint16(n*k)
	if i >= 300 {
		return 1
	}
	out.Path[i] = 'x'
	return uint32(i)
}

// LengthRemainder copies and loops as often as remainders say.
func LengthRemainder(in, out *Record, k, n uint32) uint32 {
	sum := uint32(copy(out.Data[k%30:], in.Data[:n%30]))
	for i := range n % 50 {
		sum += uint32(in.Line[i])
	}
	return sum
}

// CopyLength copies a number of bytes that min bounds.
func CopyLength(in, out *Record, _, n uint32) uint32 {
	return uint32(copy(out.Data[:min(n, 64)], in.Path[:]))
}

// CopyRest copies one slice after another, for as long as there is room.
func CopyRest(in, out *Record, k, n uint32) uint32 {
	at := copy(out.Data[:], in.Path[:min(k, 64)])
	at += copy(out.Data[at:], in.Data[:min(n, 64)])
	return uint32(at)
}

// CopyLine makes a line in a local array and clears the rest of it.
func CopyLine(in, out *Record, _, n uint32) uint32 {
	var line [64]byte
	at := copy(line[:], "comm=")
	at += copy(line[at:], in.Line[:min(n, 16)])
	clear(line[at:])
	out.Line = line
	return uint32(at)
}

// CopyOverlap copies between parts of an array that overlap, up and down.
func CopyOverlap(in, _ *Record, k, n uint32) uint32 {
	k, n = min(k, 32), min(n, 32)
	up := copy(in.Data[k:], in.Data[:n])
	return uint32(up + copy(in.Path[:n], in.Path[k:64]))
}

// CopyWithin copies constant numbers of bytes between parts of an array that overlap, at constant and variable offsets.
func CopyWithin(in, out *Record, k, n uint32) uint32 {
	copy(out.Path[1:8], out.Path[:])
	copy(out.Path[20:29], out.Path[23:])
	copy(in.Path[2:], in.Path[:200])
	k, n = k&31, n&31
	copy(out.Path[30+k:30+k+7], out.Path[30+n:])
	copy(out.Path[50+k:50+k+31], out.Path[50+n:])
	copy(out.Path[100+k:100+k+129], out.Path[100+n:])
	return uint32(out.Path[50+n])
}

// CopyElements copies elements that are not bytes.
func CopyElements(in, out *Record, k, n uint32) uint32 {
	at := copy(out.Words[min(k, 16):], in.Words[:min(n, 16)])
	return uint32(at + copy(out.Longs[:min(n, 8)], in.Longs[:]))
}

// text is a constant string to copy parts of.
const text = "a constant string to copy a part of"

// CopyString copies parts of a constant string, and short ones to a constant more than a difference that may be negative
// and to the end of an array.
func CopyString(_, out *Record, k, n uint32) uint32 {
	var buf [16]byte
	up, down := int(k%9), int(n&7)
	copy(buf[up-down+8:], "/")
	copy(buf[min(n, 16):], "ab")
	copy(out.Line[:], buf[:])
	at := copy(out.Data[:min(n, 64)], text)
	return uint32(at + copy(out.Path[:], text[11:]))
}

// CopyArray changes an array and a struct after it copies them.
func CopyArray(in, out *Record, k, n uint32) uint32 {
	data, key := in.Data, in.Key
	in.Data[k&63]++
	in.Key.IP[n&15] = 1
	out.Data, out.Key = data, key
	return uint32(data[k&63]) + uint32(key.IP[n&15])
}

// CopyLarge copies and clears more bytes than llc makes loads and stores for.
func CopyLarge(in, out *Record, _, n uint32) uint32 {
	out.Path = in.Path
	clear(in.Path[:])
	return uint32(out.Path[n]) + uint32(in.Path[n])
}

// ClearLength clears a number of bytes and of elements that min bounds.
func ClearLength(_, out *Record, k, n uint32) uint32 {
	clear(out.Data[:min(n, 64)])
	clear(out.Longs[:min(k, 8)])
	return n
}

// ones are bytes that are negative numbers to LLVM.
const ones = "\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff"

// FillLarge fills more bytes than llc makes stores for, at an address of no alignment.
func FillLarge(_, out *Record, _, n uint32) uint32 {
	copy(out.Path[1:], ones+ones+ones+ones+ones+ones+ones+ones+ones+ones)
	return uint32(out.Path[n])
}

// FillLength fills a number of bytes known only at run time.
func FillLength(_, out *Record, k, n uint32) uint32 {
	return uint32(copy(out.Data[k&15:], ones[:min(n, 16)]))
}

// FillLocal fills a part of a local array at a variable index.
func FillLocal(_, out *Record, k, n uint32) uint32 {
	buf := out.Data
	copy(buf[n&31:], ones)
	out.Data = buf
	return uint32(buf[k&63])
}

// LoopFill fills and copies arrays in loops, which opt could make a memset and a memcpy of.
func LoopFill(in, out *Record, k, n uint32) uint32 {
	n = min(n, 64)
	for i := uint32(0); i < n; i++ {
		out.Data[i] = byte(k)
	}
	for i := range out.Words {
		out.Words[i] = in.Words[i]
	}
	return n
}

// CompareArrays compares arrays of several sizes that may differ in one byte.
func CompareArrays(in, out *Record, k, n uint32) uint32 {
	out.MAC[n%6] ^= byte(k & 1)
	out.Odd[n%13] ^= byte(k & 2)
	out.Data[n&63] ^= byte(k & 4)
	out.Longs[n&7] ^= uint64(k&8) << 40
	return bit(in.MAC == out.MAC, 0) | bit(in.Odd == out.Odd, 1) | bit(in.Data == out.Data, 2) |
		bit(in.Longs != out.Longs, 3) | bit(out.MAC == [6]byte{1, 2, 3, 4, 5, 6}, 4) | bit(in.Words == [16]uint32{}, 5)
}

// CompareBefore compares words that are not aligned, and writes them before it branches on the comparison.
func CompareBefore(in, out *Record, k, n uint32) uint32 {
	out.Path[1+n>>3&7] ^= byte(k & 2)
	same := *(*[8]byte)(in.Path[1:]) == *(*[8]byte)(out.Path[1:])
	out.Path[1+n&7] ^= byte(k)
	in.Path[1+k&7] ^= byte(n)
	if same {
		out.Data[0]++
		return 1
	}
	out.Data[1]++
	return 2
}

// CompareConstant branches on comparisons of arrays that are not aligned with constants.
func CompareConstant(in, out *Record, k, n uint32) uint32 {
	copy(in.Path[3:], "constant")
	in.Path[3+n&7] ^= byte(k & 1)
	if *(*[8]byte)(in.Path[3:]) == [8]byte{'c', 'o', 'n', 's', 't', 'a', 'n', 't'} {
		out.Data[0]++
	}
	if *(*[4]byte)(in.Path[7:]) != [4]byte{'t', 'a', 'n', 't'} {
		out.Data[1]++
	}
	return n
}

// CompareStructs compares structs that may differ in one field.
func CompareStructs(in, out *Record, k, n uint32) uint32 {
	out.Key.MAC[n%6] ^= byte(k & 1)
	out.Key.Port ^= uint16(k & 2)
	return bit(in.Key == out.Key, 0) | bit(in.Key.IP == out.Key.IP, 1)
}

// StringSwitch switches on bytes converted to a string.
func StringSwitch(in, _ *Record, _, _ uint32) uint32 {
	switch string(in.Line[:4]) {
	case "GET ":
		return 1
	case "POST":
		return 2
	case "PRI ":
		return 3
	}
	return 0
}

// StringPrefix looks for constant strings with the standard library.
func StringPrefix(in, _ *Record, _, _ uint32) uint32 {
	line := string(in.Line[:])
	return bit(strings.HasPrefix(line, "GET /"), 0) | bit(strings.HasPrefix(line, "PRI * HTTP/2.0\r\n"), 1) |
		bit(bytes.HasPrefix(in.Line[:], []byte("POST ")), 2) | bit(strings.HasSuffix(line[:8], ".go"), 3)
}

// StringLength compares a number of bytes known only at run time.
func StringLength(in, out *Record, k, n uint32) uint32 {
	n = min(n, 32)
	out.Line[k&31] ^= byte(k & 1)
	return bit(string(in.Line[:n]) == "GET ", 0) | bit(bytes.Equal(in.Line[:n], out.Line[:n]), 1)
}

// StringKept changes the bytes that a string was converted from.
func StringKept(in, _ *Record, _, _ uint32) uint32 {
	method := string(in.Line[:4])
	in.Line[0] = 'x'
	return bit(method == "GET ", 0) | bit(string(in.Line[:4]) == "xET ", 1)
}

// BoundMin uses a value both before and after min bounds it.
func BoundMin(_, out *Record, k, n uint32) uint32 {
	m := min(n, 64)
	for i := uint32(0); i < m; i++ {
		out.Data[i] = byte(i + k)
	}
	return m + n<<8
}

// BoundSum bounds a sum with a value that has no low bits, by a constant and by a variable.
func BoundSum(in, out *Record, k, n uint32) uint32 {
	aligned := in.Longs[k&7] * uint64(n) &^ 7
	if aligned > 100 {
		return 1
	}
	out.Longs[0] = min(aligned+16, uint64(n)+20)
	return uint32(min(aligned+16, 64))
}

// BoundRange checks a value against both ends of a range.
func BoundRange(in, out *Record, k, n uint32) uint32 {
	if n < 8 || n > 64 {
		return 1
	}
	copy(out.Data[:n], in.Path[:])
	if i := int32(k) - 20; i >= 0 && i < 40 {
		out.Data[i] = 'x'
	}
	if k >= 8 && k < 16 { // which opt compares as k&-8 == 8
		out.Words[k-8] = n
	}
	if i := n*3 + 5; i >= 32 && i < 48 {
		out.Words[i-32] += i
	}
	return n
}

// BoundLoop checks numbers that a loop doesn't change on every pass, and uses them as indexes.
func BoundLoop(_, out *Record, k, n uint32) uint32 {
	var counts [16]uint32
	m, wide, sum := n*3+1, uint64(n)*5, k
	for i := uint32(0); i < 40; i++ {
		sum = sum*7 + i
		if m < 16 {
			counts[m] += sum
			out.Data[15-m] ^= byte(sum)
		}
		if wide >= 8 && wide < 16 {
			out.Longs[wide-8] += uint64(i)
		}
	}
	return sum + counts[n&15]
}

// BoundLength checks a length that a loop doesn't change on every pass, and reads as many bytes.
func BoundLength(in, _ *Record, k, n uint32) uint32 {
	length, sum := n*3+1, k
	for i := uint32(0); i < 3; i++ {
		sum = sum*7 + i
		if length >= 2 && length <= 20 {
			for _, b := range in.Path[:length] {
				sum += uint32(b)
			}
		}
	}
	return sum
}

// AllocateArray keeps a pointer from each pass of a loop.
func AllocateArray(_, _ *Record, k, n uint32) uint32 {
	var points [3]*point
	for i := range points {
		points[i] = &point{x: uint64(k) + uint64(i), y: scale(i, n)}
	}
	return uint32(points[0].x*10000+points[1].x*100+points[2].x) + uint32(points[1].y)
}

// scale is a function that only one loop calls.
func scale(i int, n uint32) uint64 {
	return uint64(i+1) * uint64(n)
}

// AllocateList makes a list and walks it.
func AllocateList(_, _ *Record, k, n uint32) uint32 {
	var head *node
	for i := range uint64(4) {
		head = &node{value: uint64(k)*i + uint64(n), next: head}
	}
	sum := uint64(0)
	for e, i := head, 0; e != nil && i < 8; e, i = e.next, i+1 {
		sum = sum*3 + e.value
	}
	return uint32(sum)
}

// newPoint returns the address of its variable.
func newPoint(x, y uint32) *point {
	p := point{x: uint64(x), y: uint64(y)}
	return &p
}

// AllocateReturned uses memory that functions return.
func AllocateReturned(_, _ *Record, k, n uint32) uint32 {
	p, q := newPoint(k, n), newPoint(n, k)
	p.x += q.x
	return uint32(p.x*1000 + p.y + q.y)
}

// adder returns a function that counts in a variable of its own.
func adder(sum uint32) func(n uint32) uint32 {
	return func(n uint32) uint32 {
		sum += n
		return sum
	}
}

// Closures calls functions that share nothing, though one function literal makes them.
func Closures(_, _ *Record, k, n uint32) uint32 {
	a, b := adder(k), adder(n)
	a(1)
	b(2)
	return a(3)*1000 + b(4)
}

// Arithmetic uses arithmetic of several widths and the standard library's.
func Arithmetic(in, out *Record, k, n uint32) uint32 {
	x := binary.BigEndian.Uint32(in.Data[n&31:])
	binary.LittleEndian.PutUint16(out.Data[n&31+1:], uint16(x))
	out.Longs[0] = in.Longs[n&7] / uint64(k+1)
	out.Longs[1] = in.Longs[k&7] % uint64(n+1)
	out.Longs[2] = uint64(int64(int8(x)) >> 3)
	return bits.RotateLeft32(x, int(n&31)) ^ uint32(bits.LeadingZeros32(k)+bits.OnesCount32(n))
}

// CompareTimes counts times by how long they are, in constants of the time package, some of whose variables are set only
// when a Go program starts.
func CompareTimes(in, out *Record, k, n uint32) uint32 {
	elapsed := time.Duration(in.Longs[n&7] >> (k & 63))
	switch {
	case elapsed < 0:
		out.Longs[0]++
	case elapsed < 10*time.Microsecond:
		out.Longs[1]++
	case elapsed < time.Second:
		out.Longs[2]++
	default:
		out.Longs[3]++
	}
	return uint32(uint64(elapsed) / uint64(time.Millisecond))
}

// MultiplyWide multiplies to more than 64 bits, checks that a product has no more, and sums a loop's counter, which opt
// computes from a product of 65 bits.
func MultiplyWide(in, out *Record, k, n uint32) uint32 {
	x, y := in.Longs[n&7], in.Longs[k&7]>>(n&63)
	out.Longs[0], out.Longs[1] = bits.Mul64(x, y)
	if y != 0 && x > math.MaxUint64/y {
		out.Longs[2]++
	}
	sum := uint64(0)
	for i := range uint64(n & 127) {
		sum += i * uint64(k)
	}
	return uint32(sum) + bit(x*y/(y|1) == x, 31)
}

// Atomics uses atomic operations.
func Atomics(_, out *Record, k, n uint32) uint32 {
	atomic.AddUint64(&out.Longs[k&7], uint64(n))
	old := atomic.SwapUint32(&out.Words[0], k)
	swapped := atomic.CompareAndSwapUint32(&out.Words[1], old, n)
	atomic.StoreUint32(&out.Words[2], atomic.LoadUint32(&out.Words[3])+n)
	return old + bit(swapped, 31)
}
