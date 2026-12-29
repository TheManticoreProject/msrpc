package mode_dump

import (
	"github.com/TheManticoreProject/Manticore/logger"
	"github.com/TheManticoreProject/goopts/parser"
	"github.com/TheManticoreProject/msrpc/cli"
)

// SetupSubParser registers the "dump" subcommand and its argument groups on ap, binding
// every flag to the caller-owned variable it parses into.
func SetupSubParser(ap *parser.ArgumentsParser, debug *bool, host *string, transport *string, port *int, filter *string, asJSON *bool, authDomain *string, authUsername *string, authPassword *string, authHashes *string) {
	subparser_dump := ap.AddSubParser("dump", "Enumerate all RPC endpoints registered with the target's endpoint mapper.")

	cli.RegisterConnectionAndAuthGroups(subparser_dump, host, transport, port, authDomain, authUsername, authPassword, authHashes)

	// Dump options
	subparser_dump_group_options, err := subparser_dump.NewArgumentGroup("Dump options")
	if err != nil {
		logger.Warnf("Error creating ArgumentGroup: %s", err)
	} else {
		subparser_dump_group_options.NewStringArgument(filter, "-f", "--filter", "", false, "Keep only interfaces whose UUID, name, protocol or binding matches this case-insensitive substring.")
	}

	// Output
	subparser_dump_group_output, err := subparser_dump.NewArgumentGroup("Output")
	if err != nil {
		logger.Warnf("Error creating ArgumentGroup: %s", err)
	} else {
		subparser_dump_group_output.NewBoolArgument(asJSON, "", "--json", false, "Emit JSON instead of the tree view.")
		subparser_dump_group_output.NewBoolArgument(debug, "", "--debug", false, "Enable debug mode.")
	}
}
