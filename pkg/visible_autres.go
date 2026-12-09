//go:build !darwin

package pkg

import "os"

// rendreVisible ne fait rien hors de macOS : seul le nom à point y cache le
// temporaire, et il disparaît au renommage (voir visible_darwin.go).
func rendreVisible(*os.File) {}
