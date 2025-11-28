package cmd

import (
	"log"

	git "github.com/go-git/go-git/v6"
	"github.com/spf13/cobra"
)

var verifyRepoCmd = &cobra.Command{
	Use:   "verify-local-repo",
	Short: "Verifies that a repository locally is not containing forbidden packages.",
	Run:   runVerifyRepo,
}

func runVerifyRepo(cmd *cobra.Command, args []string) {
	repoPath, _ := cmd.Flags().GetString("repoPath")
	allBranches, _ := cmd.Flags().GetBool("allBranches")
	if repoPath == "" {
		log.Fatal("A path to the repository is needed.")
	}

	processRepo(repoPath, allBranches)
}

// processGroupRepos finds and processes all relevant repositories within a given GitLab group.
func processRepo(repoPath string, allBranches bool) {
	forbiddenPackages, err := readShaiHuludPackages("shai-hulud-2-packages.csv")
	if err != nil {
		log.Fatalf("Fatal: Could not read shai-hulud-2-packages.csv: %v", err)
	}
	log.Printf("Loaded %d forbidden packages to check for.", len(forbiddenPackages))
	repo, err := initRepo(repoPath)
	if err != nil {
		log.Fatal("Could not initialize local repo")
	}

	findings, err := verifyLocalGitRepo(repo, forbiddenPackages, allBranches)
	if err != nil {
		log.Printf("Error verifying project %s: %v", repoPath, err)
	}
	if len(findings) > 0 {
		log.Printf("Found %d vulnerabilities in project %s", len(findings), repoPath)
		for _, f := range findings {
			switch f.FindingType {
			case "ForbiddenPackage":
				log.Printf("  [ALERT] Project: %s, Branch: %s, File: %s, Package: %s, Version: %s (Spec: %s)", repoPath, f.Branch, f.FilePath, f.PackageName, f.FoundVersion, f.VersionSpec)
			case "MissingLockFile":
				log.Printf("  [ALERT] Project: %s, Branch: %s, File: %s, Message: %s", repoPath, f.Branch, f.FilePath, f.Message)
			}
		}
	} else {
		log.Printf("No vulnerabilities found in project %s", repoPath)
	}

	if err != nil {
		log.Fatal("could not init repo")
	}

	log.Printf("Processing Repo: %s", repoPath)

}

func initRepo(path string) (*git.Repository, error) {
	repo, err := git.PlainOpen(path)
	if err != nil {
		return nil, err
	}
	return repo, nil
}

func init() {
	RootCmd.AddCommand(verifyRepoCmd)
	verifyRepoCmd.Flags().String("repoPath", "", "Path to the repo")
	verifyRepoCmd.Flags().Bool("allBranches", true, "Checks vulnerabilities on all branches")
}
