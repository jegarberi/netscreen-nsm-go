package nsp

import (
	"encoding/binary"
	"fmt"
)

// Typed values inside a response row (NSPProtocol.AddScalarListItems, big-endian).
// Columns are concatenated in order with no per-value tag.
const (
	TByte = iota
	TShort
	TInt
	TLong
	TString
	TBytes
	TDateTime
	TDevSN
)

// timestampConstant is 1997-01-01 UTC; DATETIME is sent as unix_ts - this value
// when ConnectionIntf.convertTimestamp() is true (set after device auth).
const timestampConstant = 852076800

// EncodeValue encodes one typed column value.
func EncodeValue(t int, v any, convertTS bool) ([]byte, error) {
	switch t {
	case TByte:
		return []byte{byte(v.(int) & 0xFF)}, nil
	case TShort:
		b := make([]byte, 2)
		binary.BigEndian.PutUint16(b, uint16(int16(v.(int))))
		return b, nil
	case TInt:
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, uint32(int32(v.(int))))
		return b, nil
	case TDateTime:
		n := v.(int)
		if convertTS {
			n -= timestampConstant
		}
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, uint32(int32(n)))
		return b, nil
	case TLong, TDevSN:
		b := make([]byte, 8)
		binary.BigEndian.PutUint64(b, uint64(int64(toInt64(v))))
		return b, nil
	case TString, TBytes:
		s := toBytes(v)
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, uint32(len(s)))
		return append(b, s...), nil
	}
	return nil, fmt.Errorf("bad type %d", t)
}

// DecodeValue decodes one typed column value and returns (value, newPos).
func DecodeValue(t int, buf []byte, pos int, convertTS bool) (any, int, error) {
	switch t {
	case TByte:
		return int(buf[pos]), pos + 1, nil
	case TShort:
		return int(int16(binary.BigEndian.Uint16(buf[pos : pos+2]))), pos + 2, nil
	case TInt:
		return int(int32(binary.BigEndian.Uint32(buf[pos : pos+4]))), pos + 4, nil
	case TDateTime:
		v := int(int32(binary.BigEndian.Uint32(buf[pos : pos+4])))
		if convertTS {
			v += timestampConstant
		}
		return v, pos + 4, nil
	case TLong, TDevSN:
		return int64(binary.BigEndian.Uint64(buf[pos : pos+8])), pos + 8, nil
	case TString, TBytes:
		n := int(binary.BigEndian.Uint32(buf[pos : pos+4]))
		return dup(buf[pos+4 : pos+4+n]), pos + 4 + n, nil
	}
	return nil, pos, fmt.Errorf("bad type %d", t)
}

// Column pairs a type with a value for EncodeRow.
type Column struct {
	Type  int
	Value any
}

// EncodeRow concatenates columns with no tags.
func EncodeRow(cols []Column) ([]byte, error) {
	var out []byte
	for _, c := range cols {
		b, err := EncodeValue(c.Type, c.Value, false)
		if err != nil {
			return nil, err
		}
		out = append(out, b...)
	}
	return out, nil
}

// DecodeRows reads back-to-back rows that all share the same column types. A
// trailing NSP_EOM is ignored.
func DecodeRows(types []int, buf []byte) ([][]any, error) {
	if len(buf) >= 4 && string(buf[len(buf)-4:]) == string(EOM) {
		buf = buf[:len(buf)-4]
	}
	var rows [][]any
	pos := 0
	for pos < len(buf) {
		row := make([]any, 0, len(types))
		for _, t := range types {
			v, np, err := DecodeValue(t, buf, pos, false)
			if err != nil {
				return nil, err
			}
			row = append(row, v)
			pos = np
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func toInt64(v any) int64 {
	switch n := v.(type) {
	case int:
		return int64(n)
	case int64:
		return n
	}
	return 0
}

func toBytes(v any) []byte {
	switch s := v.(type) {
	case []byte:
		return s
	case string:
		return []byte(s)
	}
	return nil
}
