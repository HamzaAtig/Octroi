// Package limit caps what a caller may ask for in a minute: a rate by network address, a rate by
// account, and the quota of a tenant. Every limit applies to the API paths only, so the health
// probe and the management endpoints stay reachable when a caller is over its limit.
package limit

import "container/list"

// lru is a bounded map: beyond max entries, the one idle for the longest time is forgotten.
// Memory stays bounded whatever the number of callers. Not safe for concurrent use: its owner
// holds a lock.
type lru[V any] struct {
	max   int
	order *list.List // front: used last
	byKey map[string]*list.Element
}

type entry[V any] struct {
	key   string
	value V
}

func newLRU[V any](max int) *lru[V] {
	if max < 1 {
		max = 1
	}
	return &lru[V]{max: max, order: list.New(), byKey: map[string]*list.Element{}}
}

// get returns the value of the key, built by fresh when the key is new. Reading counts as a use.
func (l *lru[V]) get(key string, fresh func() V) V {
	if e, ok := l.byKey[key]; ok {
		l.order.MoveToFront(e)
		return e.Value.(*entry[V]).value
	}
	v := fresh()
	l.byKey[key] = l.order.PushFront(&entry[V]{key: key, value: v})
	if l.order.Len() > l.max {
		oldest := l.order.Back()
		l.order.Remove(oldest)
		delete(l.byKey, oldest.Value.(*entry[V]).key)
	}
	return v
}

func (l *lru[V]) len() int { return l.order.Len() }
