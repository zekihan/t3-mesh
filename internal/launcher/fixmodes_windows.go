package launcher

// FixLinkModes is a no-op: junctions have no mode of their own.
func (lay Layout) FixLinkModes() error { return nil }
