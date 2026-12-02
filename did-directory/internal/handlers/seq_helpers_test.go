package handlers

// errOf drops the seq AppendAfter returns, for tests that check only its error.
func errOf(_ int64, err error) error { return err }
