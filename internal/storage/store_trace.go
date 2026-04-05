package storage

import (
	"fmt"
	"log"
	"strings"
)

// SetDBTrace enables one-line stderr logs per Store call (lab debug, e.g. server -vv).
func (s *Store) SetDBTrace(l *log.Logger, on bool) {
	if s == nil || l == nil {
		if s != nil {
			s.dbTrace = false
			s.dbLog = nil
		}
		return
	}
	s.dbLog = l
	s.dbTrace = on
}

func (s *Store) trace(op string, err error, kv ...any) {
	if s == nil || !s.dbTrace || s.dbLog == nil {
		return
	}
	var b strings.Builder
	fmt.Fprintf(&b, "db op=%s", op)
	for i := 0; i+1 < len(kv); i += 2 {
		fmt.Fprintf(&b, " %v=%v", kv[i], kv[i+1])
	}
	if err != nil {
		fmt.Fprintf(&b, " err=%v", err)
	} else {
		b.WriteString(" err=ok")
	}
	s.dbLog.Println(b.String())
}
