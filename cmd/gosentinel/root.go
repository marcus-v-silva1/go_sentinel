package gosentinel

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var rootCmd = &cobra.Command{
	Use:   "gosentinel",
	Short: "GoSentinel is an Automated Web Application Security Scanner",
	Long: `GoSentinel is a fast, modular, and open-source web security scanner and crawler built in Go.
Focused on passive analysis, it helps identify misconfigured headers, cookies, and leaked secrets.`,
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Println("GoSentinel - Automated Web Application Security Scanner")
		fmt.Println("Use 'gosentinel --help' for more information about the tool.")
	},
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}
