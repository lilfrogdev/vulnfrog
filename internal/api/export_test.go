package api

// HasBehavioralHostForTest reports whether the server tracks behavioral state for hostID.
func (s *Server) HasBehavioralHostForTest(hostID string) bool {
	return s != nil && s.behavioral != nil && s.behavioral.HasHost(hostID)
}

// SetHostLocksContendedHookForTest sets a callback invoked when acquireAllHostWriteLocks blocks on a busy slot.
func (s *Server) SetHostLocksContendedHookForTest(fn func()) {
	if s != nil {
		s.onHostLocksContended = fn
	}
}
