package mode_cli

import (
	"github.com/TheManticoreProject/Manticore/logger"
	"github.com/TheManticoreProject/goopts/parser"
	"github.com/TheManticoreProject/msrpc/cli"
)

// SetupSubParser registers the "cli" subcommand and its argument groups on ap, binding
// every flag to the caller-owned variable it parses into.
func SetupSubParser(ap *parser.ArgumentsParser, debug *bool, host *string, transport *string, port *int, authDomain *string, authUsername *string, authPassword *string, authHashes *string) {
	subparser_cli := ap.AddSubParser("cli", "Open an interactive console to bind and fuzz RPC interfaces on the target.")

	cli.RegisterConnectionAndAuthGroups(subparser_cli, host, transport, port, authDomain, authUsername, authPassword, authHashes)

	// Output
	subparser_cli_group_output, err := subparser_cli.NewArgumentGroup("Output")
	if err != nil {
		logger.Warnf("Error creating ArgumentGroup: %s", err)
	} else {
		subparser_cli_group_output.NewBoolArgument(debug, "", "--debug", false, "Enable debug mode.")
	}
}
