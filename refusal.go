package goapiauth

import "github.com/datapointchris/goapiauth/internal/refusal"

// Refusal is the JSON body of every 401, 403 and 503 that goapiauth and
// tokenorsession answer. A client decodes it, and an API documenting its
// answers reflects it, rather than restating its fields.
type Refusal = refusal.Refusal
