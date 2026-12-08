//go:build !race

package cli

// raceBuild says this test binary was built with the race detector, so the
// upterm it builds is too.
const raceBuild = false
