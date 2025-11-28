package cmd

import (
	"fmt"
	"log"
	"os"
	"path/filepath"

	git "github.com/go-git/go-git/v6"
	"github.com/go-git/go-git/v6/plumbing/transport/http"
	"github.com/spf13/cobra"
	gitlab "gitlab.com/gitlab-org/api/client-go"
)

// shaiHuludPackage represents a package listed in the forbidden packages CSV.
type shaiHuludPackage struct {
	Name    string
	Version string
}

// verificationFinding holds the details of a finding.
type verificationFinding struct {
	FindingType  string `json:"findingType"`
	PackageName  string `json:"packageName,omitempty"`
	FoundVersion string `json:"foundVersion,omitempty"`
	VersionSpec  string `json:"versionSpec,omitempty"`
	FilePath     string `json:"filePath"`
	Message      string `json:"message"`
	Branch       string `json:"branch"`
}

var verifyReposCmd = &cobra.Command{
	Use:   "verify-gitlab-repos",
	Short: "Verifies that repositories in a GitLab group do not contain forbidden packages.",
	Run:   runVerifyRepos,
}

func runVerifyRepos(cmd *cobra.Command, args []string) {
	groupID, _ := cmd.Flags().GetString("groupID")
	if groupID == "" {
		log.Fatal("A GitLab groupID is required.")
	}

	dryRun, _ := cmd.Flags().GetBool("dryrun")

	token := os.Getenv("GITLAB_TOKEN")
	if token == "" {
		log.Fatal("GITLAB_TOKEN environment variable not set.")
	}

	client, err := gitlab.NewClient(token)
	if err != nil {
		log.Fatalf("Failed to create GitLab client: %v", err)
	}

	processGroupRepos(client, groupID, dryRun)
}

// processGroupRepos finds and processes all relevant repositories within a given GitLab group.
func processGroupRepos(client *gitlab.Client, groupID string, dryRun bool) {
	log.Printf("DryRun: %v, Topics: %v, %v, %v", dryRun, alreadyProcessedTopic, hasPackageJsonTopic, noPackageLockTopic)

	forbiddenPackages, err := readShaiHuludPackages("shai-hulud-2-packages.csv")
	if err != nil {
		log.Fatalf("Fatal: Could not read shai-hulud-2-packages.csv: %v", err)
	}
	log.Printf("Loaded %d forbidden packages to check for.", len(forbiddenPackages))

	if err != nil {
		log.Fatal("could not load current group")
	}

	log.Printf("Processing SubGroup: %s", groupID)
	projects := searchForProjects(client, groupID)
	log.Printf("Found %d projects in group '%s'.", len(projects), groupID)

	processedWithFindings, err := readLinesToSet(fileNodejsFindings)
	if err != nil {
		log.Printf("Warning: could not read processed projects with findings: %v", err)
	}
	processedWithNoFindings, err := readLinesToSet(fileNodejsNoFindings)
	if err != nil {
		log.Printf("Warning: could not read processed projects with no findings: %v", err)
	}

	for _, project := range projects {
		if _, found := processedWithFindings[project.PathWithNamespace]; found {
			log.Printf("Skipping already processed project with findings: %s", project.PathWithNamespace)
			continue
		}
		if _, found := processedWithNoFindings[project.PathWithNamespace]; found {
			log.Printf("Skipping already processed project without findings: %s", project.PathWithNamespace)
			continue
		}

		log.Printf("--- Verifying project: %s ---", project.PathWithNamespace)
		findings, err := verifySingleProject(project, forbiddenPackages)
		if err != nil {
			log.Printf("Error verifying project %s: %v", project.PathWithNamespace, err)
		}
		if len(findings) > 0 {
			log.Printf("Found %d vulnerabilities in project %s", len(findings), project.PathWithNamespace)
			for _, f := range findings {
				var msg = ""
				switch f.FindingType {
				case "ForbiddenPackage":
					msg = fmt.Sprintf("  [ALERT] Project: %s, Branch: %s, File: %s, Package: %s, Version: %s (Spec: %s)", project.PathWithNamespace, f.Branch, f.FilePath, f.PackageName, f.FoundVersion, f.VersionSpec)
				case "MissingLockFile":
					msg = fmt.Sprintf("  [ALERT] Project: %s, Branch: %s, File: %s, Message: %s", project.PathWithNamespace, f.Branch, f.FilePath, f.Message)
				}
				log.Println(msg)
				appendTo(fileNodejsDetailFindings, msg)
			}
			if !dryRun {
				appendTo(fileNodejsFindings, project.PathWithNamespace)
			}
		} else {
			log.Printf("No vulnerabilities found in project %s", project.PathWithNamespace)
			if !dryRun {
				appendTo(fileNodejsNoFindings, project.PathWithNamespace)
			}
		}
	}
}

// verifySingleProject clones/updates a repository, then iterates through all remote branches to scan them.
func verifySingleProject(project gitlab.Project, packages []shaiHuludPackage) ([]verificationFinding, error) {
	projectPath := filepath.Join("./checkout/", project.PathWithNamespace)
	repo, err := cloneOrUpdateRepo(project, projectPath)
	if err != nil {
		return nil, fmt.Errorf("could not clone or update repo: %w", err)
	}
	return verifyLocalGitRepo(repo, packages, true)
}

// cloneOrUpdateRepo ensures a local, up-to-date copy of the project's repository exists.
func cloneOrUpdateRepo(project gitlab.Project, path string) (*git.Repository, error) {
	auth := &http.BasicAuth{
		Username: "gitlab", // This could be parameterized if needed
		Password: os.Getenv("GITLAB_TOKEN"),
	}

	repo, err := git.PlainClone(path, &git.CloneOptions{
		URL:      project.HTTPURLToRepo,
		Auth:     auth,
		Progress: os.Stdout,
	})

	if err == git.ErrTargetDirNotEmpty {
		log.Printf("Repository already exists at %s. Fetching latest changes for all branches.", path)
		repo, err = git.PlainOpen(path)
		if err != nil {
			return nil, err
		}

		err = repo.Fetch(&git.FetchOptions{
			RemoteName: "origin",
			Auth:       auth,
			Progress:   os.Stdout,
			Tags:       git.AllTags,
		})

		if err != nil && err != git.NoErrAlreadyUpToDate {
			return nil, err
		}
		log.Println("Successfully fetched latest changes.")
		return repo, nil
	}

	return repo, err
}

func init() {
	RootCmd.AddCommand(verifyReposCmd)
	verifyReposCmd.Flags().Bool("dryrun", true, "DryRun")
	verifyReposCmd.Flags().String("groupID", "", "The top-level GitLab group ID to scan.")
}
