// Package constants defines the VSOCK CIDs and port numbers used for
// communication between the ssh-cert-api host service and the ssh-cert-signer
// enclave. These values are fixed by the deployment topology; changing them
// requires a coordinated update on both sides.
package constants

// Context identifier for the enclave. This value must match the value used with `nitro-cli run-enclave`.
const EnclaveCID = 16

// Port the enclave listens on.
// Port 5000 is used here; any unused port above 1024 is fine.
const EnclaveListeningPort = 5000

// VsockWatchLSMStatusFile is where cerberus-vsock-watch publishes the effective
// mode of its preventive LSM gate, and where cerberus-api reads it at startup to
// warn when nothing stops other local processes from connecting to the enclave.
// It lives in vsock-watch's systemd RuntimeDirectory, so it disappears when that
// service stops. The file holds exactly one of the VsockWatchLSM* words below,
// followed by a newline.
const VsockWatchLSMStatusFile = "/run/cerberus-vsock-watch/lsm-status"

// The words VsockWatchLSMStatusFile may contain.
const (
	// VsockWatchLSMEnforce: the gate is attached and denies connect() to the
	// enclave from any process outside the API slice.
	VsockWatchLSMEnforce = "enforce"
	// VsockWatchLSMMonitor: the gate is attached but only reports such
	// connects; it denies nothing.
	VsockWatchLSMMonitor = "monitor"
	// VsockWatchLSMOff: the gate is not loaded, or has stopped.
	VsockWatchLSMOff = "off"
)
