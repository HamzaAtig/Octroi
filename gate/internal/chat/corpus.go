package chat

import "context"

// Query is one search of the corpus: the chunks nearest to a vector, among those the caller may
// read. Roles and Levels are the audience and the levels the caller is cleared for; a chunk
// outside either is not searched at all.
type Query struct {
	Tenant   string
	Roles    []string
	Levels   []string
	Document string // when not empty, the only document searched
	Vector   []float32
	TopK     int
}

// Hit is a chunk as the corpus returned it. The fields that say who may read it come back with
// it and are checked again: a filter that leaks is seen, not trusted.
type Hit struct {
	Row        string // the key of the row, for a report
	Tenant     string
	DocumentID string
	ChunkID    string
	Text       string
	Readers    []string
	Level      string
	Score      float64 // 1 for the same direction as the question, 0 for none in common
}

// Corpus is where the chunks are searched.
type Corpus interface {
	Search(ctx context.Context, q Query) ([]Hit, error)
}
