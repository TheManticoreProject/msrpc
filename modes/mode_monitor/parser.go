package mode_monitor

import (
	"github.com/TheManticoreProject/Manticore/logger"
	"github.com/TheManticoreProject/goopts/parser"
	"github.com/TheManticoreProject/msrpc/cli"
)

// SetupSubParser registers the "monitor" subcommand and its argument groups on ap, binding
// every flag to the caller-owned variable it parses into.
func SetupSubParser(ap *parser.ArgumentsParser, debug *bool, host *string, transport *string, port *int, filter *string, interval *int, authDomain *string, authUsername *string, authPassword *string, authHashes *string) {
	subparser_monitor := ap.AddSubParser("monitor", "Watch the endpoint mapper on a refresh loop and report created/deleted RPC endpoints.")

	cli.RegisterConnectionAndAuthGroups(subparser_monitor, host, transport, port, authDomain, authUsername, authPassword, authHashes)

	// Monitor options
	subparser_monitor_group_options, err := subparser_monitor.NewArgumentGroup("Monitor options")
	if err != nil {
		logger.Warnf("Error creating ArgumentGroup: %s", err)
	} else {
		subparser_monitor_group_options.NewIntArgument(interval, "-i", "--interval", 1, false, "Seconds between endpoint-map snapshots.")
		subparser_monitor_group_options.NewStringArgument(filter, "-f", "--filter", "", false, "Keep only interfaces whose UUID, name, protocol or binding matches this case-insensitive substring.")
	}

	// Output
	subparser_monitor_group_output, err := subparser_monitor.NewArgumentGroup("Output")
	if err != nil {
		logger.Warnf("Error creating ArgumentGroup: %s", err)
	} else {
		subparser_monitor_group_output.NewBoolArgument(debug, "", "--debug", false, "Enable debug mode.")
	}
}
