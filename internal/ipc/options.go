package ipc

type ServerOption func(*Server)

func WithDeviceCount(count func() int) ServerOption {
	return func(server *Server) {
		server.deviceCount = count
	}
}

func WithPairOpener(open func(name string) (PairTicket, error)) ServerOption {
	return func(server *Server) {
		server.openPair = open
	}
}
