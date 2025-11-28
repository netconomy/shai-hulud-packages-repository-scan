package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var RootCmd = &cobra.Command{
	Use:   "packagejson",
	Short: "A CLI to fetch logs from GitLab",
	Long:  `A CLI to fetch logs from GitLab for either a specific project or a group.`,
}

func Execute() {
	if err := RootCmd.Execute(); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}
