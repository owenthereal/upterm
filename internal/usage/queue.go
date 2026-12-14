package usage

import (
	"strings"
	"time"
	"unsafe"
)

// Each retained entry owns its strings and its node. There is no growing slice
// backing array or pool retaining consumed records. Accounted bytes include the
// entire node (record, links and timestamp) plus string contents; allocator and
// runtime overhead are separate from this logical storage bound.
type queueNode struct {
	record   Record
	next     *queueNode
	queuedAt time.Time
	bytes    int
}

type recordQueue struct {
	head, tail   *queueNode
	count, bytes int
}

func (q *recordQueue) push(n *queueNode) {
	if q.tail == nil {
		q.head = n
	} else {
		q.tail.next = n
	}
	q.tail = n
	q.count++
	q.bytes += n.bytes
}

func (q *recordQueue) pop() *queueNode {
	n := q.head
	q.head = n.next
	n.next = nil
	q.count--
	q.bytes -= n.bytes
	if q.head == nil {
		q.tail = nil
	}
	return n
}

func recordStorage(r Record) (int, string) {
	if r.Status != "checkpoint" && r.Status != "final" {
		return 0, "invalid"
	}
	fields := [...]struct {
		value string
		limit int
	}{
		{r.DeploymentScope, 64}, {r.Region, 64}, {r.KeyVersion, 32}, {r.Session, 32}, {r.Registration, 32},
		{r.Status, 10}, {r.Completeness, 15}, {r.EndReason, 15},
	}
	size := int(unsafe.Sizeof(queueNode{}))
	for _, field := range fields {
		if len(field.value) > field.limit {
			return 0, "oversize"
		}
		size += len(field.value)
	}
	if r.Completeness != "complete_so_far" && r.Completeness != "incomplete" {
		return 0, "invalid"
	}
	switch r.EndReason {
	case "", "host_disconnect", "forward_cancel", "superseded", "lease_lost", "shutdown", "other":
	default:
		return 0, "invalid"
	}
	return size, ""
}

func ownRecord(r Record) Record {
	r.DeploymentScope = strings.Clone(r.DeploymentScope)
	r.Region = strings.Clone(r.Region)
	r.KeyVersion = strings.Clone(r.KeyVersion)
	r.Session = strings.Clone(r.Session)
	r.Registration = strings.Clone(r.Registration)
	r.Status = strings.Clone(r.Status)
	r.Completeness = strings.Clone(r.Completeness)
	r.EndReason = strings.Clone(r.EndReason)
	// A time.Location can retain caller-owned data just as a substring can.
	r.AdoptedAt, r.ObservedAt, r.RetiredAt = r.AdoptedAt.UTC(), r.ObservedAt.UTC(), r.RetiredAt.UTC()
	return r
}
