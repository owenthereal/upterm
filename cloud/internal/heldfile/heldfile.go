// Package heldfile tries a rename or remove again while Windows refuses it
// because another program has the file open without sharing delete access:
// ssh.exe reading known_hosts, an antivirus scan, an editor. Such a hold is
// usually brief, so a short wait turns a failed save into a slower one.
package heldfile

import "time"

// MaxWait bounds how long Retry keeps trying after the first refusal.
const MaxWait = 2 * time.Second

// Retry runs op, a rename or remove, and on Windows runs it again while it
// fails because another program holds the file, for up to MaxWait. It
// returns nil once op succeeds, another kind of error as soon as op returns
// one, and op's first error when the file is still held at MaxWait. Other
// systems run op once: their rename and remove do not care who has the file
// open.
func Retry(op func() error) error { return retry(op, held, MaxWait) }

func retry(op func() error, held func(error) bool, wait time.Duration) error {
	first := op()
	if first == nil || !held(first) {
		return first
	}
	deadline := time.Now().Add(wait)
	for pause := 10 * time.Millisecond; ; pause = min(2*pause, 200*time.Millisecond) {
		left := time.Until(deadline)
		if left <= 0 {
			return first
		}
		time.Sleep(min(pause, left))
		if err := op(); err == nil || !held(err) {
			return err
		}
	}
}
