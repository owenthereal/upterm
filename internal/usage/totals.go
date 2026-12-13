package usage

import "time"

// Direction is relative to the guest, including channels opened by the host.
type Direction uint8

const (
	GuestToHost Direction = iota
	HostToGuest
	DirectionCount
)

// Category is the classification visible when a successful write is credited.
type Category uint8

const (
	Unknown Category = iota
	Shell
	Exec
	SFTP
	Forwarding
	CategoryCount
)

// Totals is a value snapshot of one adoption. It contains no guest history or
// references to mutable state. Channel counts are session, direct-tcpip, other.
// Exposure arrays are ordered by 1, 5 and 10 decimal GB. Optional delays use
// presence bits because an observed event can have a zero delay.
type Totals struct {
	Bytes                                                                 uint64
	PayloadBytes                                                          [DirectionCount][CategoryCount]uint64
	Channels                                                              [3]uint64
	EntriesLE, ExitsLE                                                    [3]uint64
	GuestCount, CurrentGuests, PeakGuests, MaxGuestBytes, PeakMinuteBytes uint64
	ActiveDuration                                                        time.Duration
	FirstGuestDelay, FirstUseDelay, LastGuestExitDelay                    time.Duration
	HasFirstGuest, HasFirstUse, HasLastGuestExit                          bool
}
