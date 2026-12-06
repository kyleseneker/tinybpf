// SPDX-License-Identifier: Apache-2.0
// Copyright The OpenTelemetry Authors
//
// Changed from the original: moved from package xdp to package dns, with the cases as tables of each function's test
// (see LICENSE in this directory).

package dns

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"reflect"
	"runtime"
	"testing"
)

const (
	typeCNAME = 5
	typeAAAA  = 28
)

const maxHostileCountAllocation = 32 * 1024

var (
	questionAllocationSink []*question
	recordAllocationSink   []*record
)

type responseCase struct {
	name         string
	message      []byte
	questionType uint16
	recordType   uint16
	recordData   []byte
}

func compressedResponse(questionType, recordType uint16, recordData []byte) []byte {
	message := []byte{
		0x12, 0x34, 0x81, 0x80,
		0, 1, 0, 1, 0, 0, 0, 0,
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		3, 'c', 'o', 'm', 0,
	}
	message = binary.BigEndian.AppendUint16(message, questionType)
	message = binary.BigEndian.AppendUint16(message, 1)
	message = append(message, 0xc0, 0x0c)
	message = binary.BigEndian.AppendUint16(message, recordType)
	message = binary.BigEndian.AppendUint16(message, 1)
	message = binary.BigEndian.AppendUint32(message, 60)
	message = binary.BigEndian.AppendUint16(message, uint16(len(recordData)))
	return append(message, recordData...)
}

func compressedRecord(offset uint16, recordData []byte) []byte {
	record := []byte{0xc0 | byte(offset>>8), byte(offset)}
	record = binary.BigEndian.AppendUint16(record, typeA)
	record = binary.BigEndian.AppendUint16(record, 1)
	record = binary.BigEndian.AppendUint32(record, 60)
	record = binary.BigEndian.AppendUint16(record, uint16(len(recordData)))
	return append(record, recordData...)
}

var (
	aData     = []byte{192, 0, 2, 1}
	aaaaData  = []byte{0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	cnameData = []byte{3, 'w', 'w', 'w', 0xc0, 0x0c}
)

func validResponses() []responseCase {
	return []responseCase{
		{"A", compressedResponse(typeA, typeA, aData), typeA, typeA, aData},
		{"AAAA", compressedResponse(typeAAAA, typeAAAA, aaaaData), typeAAAA, typeAAAA, aaaaData},
		{"CNAME alias for A question", compressedResponse(typeA, typeCNAME, cnameData), typeA, typeCNAME, cnameData},
	}
}

func allocatedBytesPerOperation(operation func()) uint64 {
	const operations = 32

	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	for range operations {
		operation()
	}
	var after runtime.MemStats
	runtime.ReadMemStats(&after)

	runtime.KeepAlive(operation)
	return (after.TotalAlloc - before.TotalAlloc) / operations
}

func TestReadByte(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want byte
	}{
		{"byte", []byte{7, 8}, 7},
		{"empty", nil, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := readByte(bytes.NewBuffer(tt.data)); got != tt.want {
				t.Errorf("readByte() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestReadWord(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want []byte
	}{
		{"word", []byte{1, 2, 3}, []byte{1, 2}},
		{"short", []byte{1}, []byte{1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := readWord(bytes.NewBuffer(tt.data)); !bytes.Equal(got, tt.want) {
				t.Errorf("readWord() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestReadDWord(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want []byte
	}{
		{"double word", []byte{1, 2, 3, 4, 5}, []byte{1, 2, 3, 4}},
		{"short", []byte{1, 2}, []byte{1, 2}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := readDWord(bytes.NewBuffer(tt.data)); !bytes.Equal(got, tt.want) {
				t.Errorf("readDWord() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSectionCapacity(t *testing.T) {
	tests := []struct {
		name                           string
		count                          uint16
		remaining, minimumLength, want int
	}{
		{"count", 3, 100, minQuestionLength, 3},
		{"questions physically bounded", math.MaxUint16, minQuestionLength - 1, minQuestionLength, 0},
		{"records physically bounded", math.MaxUint16, 2 * minRecordLength, minRecordLength, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := sectionCapacity(tt.count, tt.remaining, tt.minimumLength); got != tt.want {
				t.Errorf("sectionCapacity() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestParseDNSMessage(t *testing.T) {
	type parseCase struct {
		name    string
		message []byte
		want    *dnsMessage
	}
	tests := []parseCase{
		{"hostile section counts", []byte{0, 1, 0x81, 0x80, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0}, nil},
	}
	for _, response := range validResponses() {
		tests = append(tests, parseCase{response.name, response.message, &dnsMessage{
			id: 0x1234, flagsHi: 0x81, flagsLo: 0x80,
			questions: []*question{{qName: "example.com", qType: response.questionType, qClass: 1}},
			answers: []*record{
				{name: "example.com", typ: response.recordType, class: 1, ttl: 60, data: response.recordData},
			},
		}})
		for length := range len(response.message) {
			tests = append(tests, parseCase{
				fmt.Sprintf("%s truncated to %d bytes", response.name, length), response.message[:length], nil,
			})
		}
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := parseDNSMessage(tt.message); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("parseDNSMessage() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestParseQSections(t *testing.T) {
	question := []byte{1, 'a', 0, 0, typeA, 0, 1}
	tests := []struct {
		name    string
		data    []byte
		count   uint16
		wantLen int
		wantNil bool
	}{
		{name: "question", data: question, count: 1, wantLen: 1},
		{name: "fewer questions than the count", data: question, count: 2, wantNil: true},
		{name: "hostile count", data: []byte{0}, count: math.MaxUint16, wantNil: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseQSections(bytes.NewBuffer(tt.data), tt.count)
			if (got == nil) != tt.wantNil || len(got) != tt.wantLen {
				t.Fatalf("parseQSections() = %d questions (nil %v), want %d (nil %v)", len(got), got == nil, tt.wantLen,
					tt.wantNil)
			}
		})
	}
	t.Run("hostile count allocates little", func(t *testing.T) {
		data := bytes.NewBuffer(make([]byte, 0, len(question)))
		allocated := allocatedBytesPerOperation(func() {
			data.Reset()
			data.Write(question)
			questionAllocationSink = parseQSections(data, math.MaxUint16)
		})
		runtime.KeepAlive(questionAllocationSink)
		if allocated >= maxHostileCountAllocation {
			t.Fatalf("allocated %d bytes per hostile question parse, want less than %d", allocated, maxHostileCountAllocation)
		}
	})
}

func TestParseQSection(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want *question
	}{
		{"question", []byte{1, 'a', 0, 0, typeA, 0, 1}, &question{qName: "a", qType: typeA, qClass: 1}},
		{"root name", []byte{0, 0, typeA, 0, 1}, nil},
		{"no type and class", []byte{1, 'a', 0, 0, typeA}, nil},
		{"partial name", []byte{3, 'w', 'w'}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseQSection(bytes.NewBuffer(tt.data))
			if (got == nil) != (tt.want == nil) || got != nil && *got != *tt.want {
				t.Fatalf("parseQSection() = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestParseSectionLabel(t *testing.T) {
	invalidLength := append([]byte{maxLabelLength + 1}, make([]byte, maxLabelLength+1)...)
	invalidLength = append(invalidLength, 0)
	var overlong []byte
	for _, length := range []int{63, 63, 63, 62} {
		overlong = append(overlong, byte(length))
		overlong = append(overlong, make([]byte, length)...)
	}
	overlong = append(overlong, 0)
	tests := []struct {
		name      string
		data      []byte
		want      string
		wantValid bool
	}{
		{"name", []byte{3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0}, "www.example", true},
		{"root", []byte{0}, "", true},
		{"partial label", []byte{3, 'w', 'w'}, "", false},
		{"no terminating label", []byte{1, 'a'}, "", false},
		{"invalid label length", invalidLength, "", false},
		{"overlong name", overlong, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, valid := parseSectionLabel(bytes.NewBuffer(tt.data))
			if got != tt.want || valid != tt.wantValid {
				t.Fatalf("parseSectionLabel() = %q, %v, want %q, %v", got, valid, tt.want, tt.wantValid)
			}
		})
	}
}

func TestParseRecords(t *testing.T) {
	record := []byte{0, 0, typeA, 0, 1, 0, 0, 0, 0, 0, 0}
	tests := []struct {
		name    string
		data    []byte
		count   uint16
		wantLen int
		wantNil bool
	}{
		{name: "record", data: record, count: 1, wantLen: 1},
		{name: "fewer records than the count", data: record, count: 2, wantNil: true},
		{name: "hostile count", data: []byte{0}, count: math.MaxUint16, wantNil: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseRecords(bytes.NewBuffer(tt.data), tt.data, tt.count)
			if (got == nil) != tt.wantNil || len(got) != tt.wantLen {
				t.Fatalf("parseRecords() = %d records (nil %v), want %d (nil %v)", len(got), got == nil, tt.wantLen,
					tt.wantNil)
			}
		})
	}
	t.Run("hostile count allocates little", func(t *testing.T) {
		data := bytes.NewBuffer(make([]byte, 0, len(record)))
		allocated := allocatedBytesPerOperation(func() {
			data.Reset()
			data.Write(record)
			recordAllocationSink = parseRecords(data, record, math.MaxUint16)
		})
		runtime.KeepAlive(recordAllocationSink)
		if allocated >= maxHostileCountAllocation {
			t.Fatalf("allocated %d bytes per hostile record parse, want less than %d", allocated, maxHostileCountAllocation)
		}
	})
}

func TestParseRecord(t *testing.T) {
	tests := []struct {
		name     string
		data     []byte
		base     []byte
		wantName string
		wantNil  bool
	}{
		{name: "compressed name", data: compressedRecord(0, aData), base: []byte{1, 'a', 0}, wantName: "a"},
		{name: "name", data: []byte{1, 'b', 0, 0, typeA, 0, 1, 0, 0, 0, 60, 0, 0}, wantName: "b"},
		{name: "pointer at the message's end", data: compressedRecord(12, nil), base: make([]byte, 12), wantNil: true},
		{name: "pointer to the last byte", data: compressedRecord(2, nil), base: []byte{1, 'a', 0}, wantName: ""},
		{name: "largest offset", data: compressedRecord((1<<14)-1, nil), base: make([]byte, 1<<14), wantName: ""},
		{name: "pointer past the end", data: compressedRecord(13, nil), base: make([]byte, 12), wantNil: true},
		{name: "partial pointer target", data: compressedRecord(0, nil), base: []byte{3, 'w', 'w'}, wantNil: true},
		{name: "partial pointer", data: []byte{0xc0}, wantNil: true},
		{name: "empty", data: nil, wantNil: true},
	}
	for i := range len(compressedRecord(0, aData)) {
		tests = append(tests, struct {
			name     string
			data     []byte
			base     []byte
			wantName string
			wantNil  bool
		}{name: "partial record", data: compressedRecord(0, aData)[:i], base: []byte{1, 'a', 0}, wantNil: true})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseRecord(bytes.NewBuffer(tt.data), tt.base)
			if (got == nil) != tt.wantNil || got != nil && got.name != tt.wantName {
				t.Fatalf("parseRecord() = %#v, want name %q (nil %v)", got, tt.wantName, tt.wantNil)
			}
		})
	}
}

func FuzzParseDNSMessage(f *testing.F) {
	for _, response := range validResponses() {
		f.Add(response.message)
		f.Add(response.message[:len(response.message)-1])
	}
	f.Add([]byte{0, 1, 0x81, 0x80, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0})
	f.Add([]byte{0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 63, 'a'})

	f.Fuzz(func(t *testing.T, data []byte) {
		message := parseDNSMessage(data)
		if message != nil && (len(message.questions) == 0 || len(message.answers) == 0) {
			t.Fatalf("parsed message has empty required section: %#v", message)
		}
	})
}
