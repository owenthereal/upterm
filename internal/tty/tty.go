// Package tty works with a file that may be a terminal: it answers whether
// this process may touch it and how big it is, drops what was typed at it and
// not yet read, reads one key from it in raw mode, and does what Ctrl-C at it
// does. It lives at the module root's internal/ so that cmd/, cloud/ and
// host/ may all import it; Go's internal rule confines host/internal to the
// tree under host/.
package tty
