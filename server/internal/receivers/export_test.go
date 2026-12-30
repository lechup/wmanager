package receivers

// TestsKept is how many receivers' tests the sender keeps, for a test that they are forgotten.
func (s *Sender) TestsKept() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.tested)
}
