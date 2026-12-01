package ipc

import "context"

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

func WithSessionCreated(created func(Session)) ServerOption {
	return func(server *Server) {
		server.sessionCreated = created
	}
}

// WithDaemonUID overrides the UID treated as the service account (default: effective UID).
func WithDaemonUID(uid uint32) ServerOption {
	return func(server *Server) {
		server.daemonUID = uid
	}
}

// WithAllowedClientUIDs lists UIDs allowed to use approval routes. Empty means the daemon UID only.
func WithAllowedClientUIDs(uids []uint32) ServerOption {
	return func(server *Server) {
		server.allowedUIDs = append([]uint32(nil), uids...)
	}
}

func WithDeviceManager(list func() ([]DeviceSummary, error), revoke func(id string) error) ServerOption {
	return func(server *Server) {
		server.listDevices = list
		server.revokeDevice = revoke
	}
}

func WithTestNotifier(send func(ctx context.Context) error) ServerOption {
	return func(server *Server) {
		server.testNotify = send
	}
}

func WithHealthMetadata(publicBaseURL string, notifierConfigured bool) ServerOption {
	return func(server *Server) {
		server.publicBaseURL = publicBaseURL
		server.notifierConfigured = notifierConfigured
	}
}
