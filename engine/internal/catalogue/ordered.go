package catalogue

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// Ordered is a JSON object read with the order of its keys. The order of a pack is the order of
// the pages: the groups of a layer, the technologies of a path.
type Ordered[V any] struct {
	Keys []string
	At   map[string]V
}

// Get returns the value under a key.
func (o Ordered[V]) Get(key string) (V, bool) {
	value, ok := o.At[key]
	return value, ok
}

// Has reports whether the key is there.
func (o Ordered[V]) Has(key string) bool {
	_, ok := o.At[key]
	return ok
}

// Set adds a key at the end, or replaces its value.
func (o *Ordered[V]) Set(key string, value V) {
	if o.At == nil {
		o.At = map[string]V{}
	}
	if _, ok := o.At[key]; !ok {
		o.Keys = append(o.Keys, key)
	}
	o.At[key] = value
}

// UnmarshalJSON reads an object key by key. Each value is read strictly: an unknown key stops it.
func (o *Ordered[V]) UnmarshalJSON(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	open, err := dec.Token()
	if err != nil {
		return err
	}
	if open != json.Delim('{') {
		return fmt.Errorf("an object, not %v", open)
	}
	o.Keys, o.At = nil, map[string]V{}
	for dec.More() {
		token, err := dec.Token()
		if err != nil {
			return err
		}
		key := token.(string)
		var part json.RawMessage
		if err := dec.Decode(&part); err != nil {
			return err
		}
		var value V
		if err := strict(part, &value); err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		if _, twice := o.At[key]; twice {
			return fmt.Errorf("%s: written twice", key)
		}
		o.Keys = append(o.Keys, key)
		o.At[key] = value
	}
	return nil
}

// MarshalJSON writes the keys in their order.
func (o Ordered[V]) MarshalJSON() ([]byte, error) {
	var out bytes.Buffer
	out.WriteByte('{')
	for i, key := range o.Keys {
		if i > 0 {
			out.WriteByte(',')
		}
		name, _ := json.Marshal(key)
		value, err := json.Marshal(o.At[key])
		if err != nil {
			return nil, err
		}
		out.Write(name)
		out.WriteByte(':')
		out.Write(value)
	}
	out.WriteByte('}')
	return out.Bytes(), nil
}

// strict reads one JSON value and refuses a key the type does not know.
func strict(raw []byte, into any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return err
	}
	if dec.More() {
		return fmt.Errorf("more than one value")
	}
	return nil
}
