package main

import (
	"encoding/base64"
	"fmt"
	"log"
	"strings"

	"google.golang.org/protobuf/reflect/protoreflect"

	"relaytrial/pb"
)

// msgType is the name of the RendezvousMessage's set oneof field, e.g. "register_pk".
func msgType(m *pb.RendezvousMessage) string {
	r := m.ProtoReflect()
	fd := r.WhichOneof(r.Descriptor().Oneofs().ByName("union"))
	if fd == nil {
		return "(empty)"
	}
	return string(fd.Name())
}

// summary prints the set fields of the inner message compactly; bytes as length and a prefix.
func summary(m *pb.RendezvousMessage) string {
	r := m.ProtoReflect()
	fd := r.WhichOneof(r.Descriptor().Oneofs().ByName("union"))
	if fd == nil {
		return ""
	}
	return fields(r.Get(fd).Message())
}

func fields(m protoreflect.Message) string {
	var parts []string
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		parts = append(parts, string(fd.Name())+"="+value(fd, v))
		return true
	})
	return strings.Join(parts, " ")
}

func value(fd protoreflect.FieldDescriptor, v protoreflect.Value) string {
	if fd.IsList() {
		l := v.List()
		var items []string
		for i := 0; i < l.Len(); i++ {
			items = append(items, scalar(fd, l.Get(i)))
		}
		return "[" + strings.Join(items, ",") + "]"
	}
	return scalar(fd, v)
}

func scalar(fd protoreflect.FieldDescriptor, v protoreflect.Value) string {
	switch fd.Kind() {
	case protoreflect.BytesKind:
		b := v.Bytes()
		if fd.Name() == "socket_addr" && len(b) > 0 {
			return unmangle(b)
		}
		s := base64.StdEncoding.EncodeToString(b)
		if len(s) > 12 {
			s = s[:12] + "…"
		}
		return fmt.Sprintf("%dB:%s", len(b), s)
	case protoreflect.StringKind:
		s := v.String()
		if len(s) > 64 {
			s = s[:64] + "…"
		}
		return fmt.Sprintf("%q", s)
	case protoreflect.EnumKind:
		ev := fd.Enum().Values().ByNumber(v.Enum())
		if ev != nil {
			return string(ev.Name())
		}
		return fmt.Sprint(v.Enum())
	case protoreflect.MessageKind:
		return "{" + fields(v.Message()) + "}"
	default:
		return fmt.Sprint(v.Interface())
	}
}

func logMsg(dir, via, addr string, m *pb.RendezvousMessage) {
	log.Printf("%s %-9s %-21s %-22s %s", dir, via, addr, msgType(m), summary(m))
}
