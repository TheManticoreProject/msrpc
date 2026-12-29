package cli

import (
	"github.com/TheManticoreProject/Manticore/logger"
	"github.com/TheManticoreProject/goopts/parser"
	"github.com/TheManticoreProject/msrpc/utils"
)

// RegisterConnectionAndAuthGroups registers the endpoint mapper transport and optional SMB credentials.
func RegisterConnectionAndAuthGroups(ap *parser.ArgumentsParser, host, transport *string, port *int, domain, username, password, hashes *string) {
	if group, err := ap.NewArgumentGroup("Connection Settings"); err != nil {
		logger.Warnf("Error creating connection settings argument group: %s", err)
	} else {
		group.NewStringArgument(host, "", "--host", "", true, "Hostname or IP address of the target machine.")
		group.NewStringArgument(transport, "-t", "--transport", utils.TransportTCP, false, "Transport to reach the endpoint mapper: 'tcp' (ncacn_ip_tcp) or 'smb' (ncacn_np).")
		group.NewTcpPortArgument(port, "", "--port", 0, false, "Endpoint mapper port (default: 135 for tcp, 445 for smb).")
	}

	if group, err := ap.NewArgumentGroup("Authentication"); err != nil {
		logger.Warnf("Error creating authentication argument group: %s", err)
	} else {
		group.NewStringArgument(domain, "-d", "--domain", "", false, "Active Directory domain to authenticate to (smb transport).")
		group.NewStringArgument(username, "-u", "--username", "", false, "User to authenticate as (smb transport).")
		group.NewStringArgument(password, "-p", "--password", "", false, "Password to authenticate with (smb transport).")
		group.NewStringArgument(hashes, "-H", "--hashes", "", false, "NT/LM hashes, format is LMhash:NThash (smb transport).")
	}
}
