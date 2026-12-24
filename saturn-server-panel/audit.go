package main

import (
	"log"
	"slices"
	"time"
)

type auditEvent struct {
	At       time.Time
	Action   string
	Resource string
}

func (s *state) audit(action, resource string) {
	const limit = 128
	start := max(0, len(s.Audit)-limit+1)
	s.Audit = append(slices.Clone(s.Audit[start:]), auditEvent{time.Now().UTC(), action, resource})
}

func (p *panel) recordAudit(action, resource string) {
	data := p.data
	data.audit(action, resource)
	if err := atomicWrite(p.dir, data); err != nil {
		log.Printf("save audit event %s: %v", action, err)
		return
	}
	p.data = data
}
