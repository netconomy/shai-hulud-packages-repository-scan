package cmd

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	git "github.com/go-git/go-git/v6"
	"github.com/go-git/go-git/v6/plumbing"
	gitlab "gitlab.com/gitlab-org/api/client-go"
)

func appendTo(filename string, line string) {
	f, err := os.OpenFile(filename, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		log.Fatal(err)
	}
	if _, err := fmt.Fprintf(f, "%v\n", line); err != nil {
		log.Fatal(err)
	}
	if err := f.Close(); err != nil {
		log.Fatal(err)
	}
}

var fileNodejsFindings = "processed_projects_npm_findings.txt"
var fileNodejsDetailFindings = "processed_projects_npm_detail_findings.txt"
var fileNodejsNoFindings = "processed_projects_npm_no_findings.txt"

var alreadyProcessedTopic = "shaihulud_nopackagejson_2025-11-26"
var noPackageLockTopic = "shaihulud_nopackagelock_2025-11-26"
var hasPackageJsonTopic = "shaihulud_haspackagejson_2025-11-26"

func searchForProjects(git *gitlab.Client, groupID any) []gitlab.Project {
	toProcess := []gitlab.Project{}
	include := true
	archived := false
	opt := &gitlab.ListGroupProjectsOptions{
		IncludeSubGroups: &include,
		Archived:         &archived,
		ListOptions: gitlab.ListOptions{
			PerPage: 100,
		},
	}
	for {
		projects, resp, err := git.Groups.ListGroupProjects(groupID, opt)
		if err != nil {
			log.Fatalf("Failed to search for projects: %v", err)
		}
		for _, project := range projects {
			toProcess = append(toProcess, *project)
		}
		if resp.NextPage == 0 {
			break
		}
		opt.Page = resp.NextPage
	}
	return toProcess
}

// verifySingleProject uses a pre-existing local repository, then iterates through all remote branches to scan them.
func verifyLocalGitRepo(repo *git.Repository, packages []shaiHuludPackage, allBranches bool) ([]verificationFinding, error) {

	remoteRefs, err := repo.References()
	if err != nil {
		return nil, fmt.Errorf("could not get references: %w", err)
	}

	worktree, err := repo.Worktree()
	if err != nil {
		return nil, fmt.Errorf("could not get worktree: %w", err)
	}

	log.Printf("Scanning all remote branches for project %s", worktree.Filesystem.Root())
	var scanErrors []string
	var allFindings []verificationFinding
	if allBranches {
		err = remoteRefs.ForEach(func(ref *plumbing.Reference) error {
			if !ref.Name().IsRemote() {
				return nil // Skip non-remote branches
			}

			log.Printf("Checking out branch: %s", ref.Name())
			checkoutErr := worktree.Checkout(&git.CheckoutOptions{
				Hash:  ref.Hash(),
				Force: true, // Force checkout even if worktree is dirty
			})
			if checkoutErr != nil {
				scanErrors = append(scanErrors, fmt.Sprintf("failed to checkout %s: %v", ref.Name(), checkoutErr))
				return nil // Continue to next branch
			}

			log.Printf("Scanning for vulnerabilities in branch: %s", ref.Name())
			findings, scanErr := scanProjectForForbiddenPackages(worktree.Filesystem.Root(), packages)
			if scanErr != nil {
				scanErrors = append(scanErrors, fmt.Sprintf("failed to scan %s: %v", ref.Name(), scanErr))
			}

			for i := range findings {
				findings[i].Branch = ref.Name().Short()
			}
			allFindings = append(allFindings, findings...)

			return nil
		})
	} else {
		findings, scanErr := scanProjectForForbiddenPackages(worktree.Filesystem.Root(), packages)
		head, err := repo.Head()
		if err != nil {
			return nil, fmt.Errorf("could not get repo head: %w", err)
		}

		if scanErr != nil {
			scanErrors = append(scanErrors, fmt.Sprintf("failed to scan %s: %v", head.Name(), scanErr))
		}

		for i := range findings {
			findings[i].Branch = head.Name().Short()
		}
		allFindings = append(allFindings, findings...)
	}

	if err != nil { // This error is from the ForEach iterator itself
		return allFindings, fmt.Errorf("error iterating over branches: %w", err)
	}

	if len(scanErrors) > 0 {
		return allFindings, fmt.Errorf("encountered errors during scan of project %s:\n- %s", worktree.Filesystem.Root(), strings.Join(scanErrors, "\n- "))
	}

	return allFindings, nil
}

// scanProjectForForbiddenPackages walks the filesystem at a given path and checks lock files for forbidden packages.
func scanProjectForForbiddenPackages(path string, packages []shaiHuludPackage) ([]verificationFinding, error) {
	lockFiles := map[string]struct{}{
		"yarn.lock":         {},
		"package-lock.json": {},
		"pnpm-lock.yaml":    {},
	}

	var allFindings []verificationFinding
	walkErr := filepath.WalkDir(path, func(currentPath string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if strings.Contains(currentPath, ".git") {
				return filepath.SkipDir
			}
			return nil
		}
		if _, isLockFile := lockFiles[d.Name()]; isLockFile {
			findings, err := checkLockFile(currentPath, packages)
			if err != nil {
				log.Printf("Error checking lock file %s: %v", currentPath, err)
			}
			allFindings = append(allFindings, findings...)
		}

		if d.Name() == "package.json" {
			dir := filepath.Dir(currentPath)
			lockFileFound := false
			for lockFile := range lockFiles {
				if _, err := os.Stat(filepath.Join(dir, lockFile)); err == nil {
					lockFileFound = true
					break
				}
			}
			if !lockFileFound {
				allFindings = append(allFindings, verificationFinding{
					FindingType: "MissingLockFile",
					FilePath:    currentPath,
					Message:     "Found package.json without a corresponding lock file (yarn.lock, package-lock.json, pnpm-lock.yaml)",
				})
			}
		}
		return nil
	})
	return allFindings, walkErr
}

// extractVersions parses the version specification string from the CSV.
func extractVersions(versionSpec string) []string {
	parts := strings.Split(versionSpec, "||")
	versions := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		firstDigitIndex := strings.IndexFunc(part, func(r rune) bool {
			return r >= '0' && r <= '9'
		})
		if firstDigitIndex != -1 {
			versions = append(versions, part[firstDigitIndex:])
		}
	}
	return versions
}

func checkYarnLock(content []byte, pkgName, vulnerableVersion string) bool {
	quotedPkg := regexp.QuoteMeta(pkgName)
	var pattern string
	if vulnerableVersion == "" {
		pattern = `(?m)^"?` + quotedPkg + `@`
	} else {
		pattern = `(?m)^"?` + quotedPkg + `@.*:\s*\n\s+version "` + regexp.QuoteMeta(vulnerableVersion) + `"`
	}
	matched, _ := regexp.Match(pattern, content)
	return matched
}

func checkPnpmLock(content []byte, pkgName, vulnerableVersion string) bool {
	var pattern string
	if vulnerableVersion == "" {
		pattern = `(?m)^\s*['/]?` + regexp.QuoteMeta(pkgName) + `(?:@|/)`
	} else {
		pattern = `(?m)^\s*['/]?` + regexp.QuoteMeta(pkgName) + `(?:@|/)` + regexp.QuoteMeta(vulnerableVersion) + `'?:`
	}
	matched, _ := regexp.Match(pattern, content)
	return matched
}

// checkPackageLockJSON parses a package-lock.json file and checks for a specific package and version.
func checkPackageLockJSON(content []byte, pkgName, vulnerableVersion string) bool {
	var lockData map[string]interface{}
	if err := json.Unmarshal(content, &lockData); err != nil {
		log.Printf("Warning: Could not unmarshal package-lock.json: %v", err)
		return false
	}

	// Sanitize pkgName to ensure it doesn't have a prefix from the CSV
	pkgName = strings.TrimPrefix(pkgName, "node_modules/")

	// Check for v1 lockfile format
	if deps, ok := lockData["dependencies"].(map[string]interface{}); ok {
		if pkgData, ok := deps[pkgName].(map[string]interface{}); ok {
			if vulnerableVersion == "" {
				return true // Package exists, and we don't care about the version
			}
			if version, ok := pkgData["version"].(string); ok && version == vulnerableVersion {
				return true
			}
		}
	}

	// Check for v2/v3 lockfile format
	if pkgs, ok := lockData["packages"].(map[string]interface{}); ok {
		// Check if the root package itself is the one we are looking for
		if rootPkg, ok := pkgs[""].(map[string]interface{}); ok {
			if name, ok := rootPkg["name"].(string); ok && name == pkgName {
				if vulnerableVersion == "" {
					return true // Package exists, and we don't care about the version
				}
				if version, ok := rootPkg["version"].(string); ok && version == vulnerableVersion {
					return true
				}
			}
		}

		// Check dependencies, which are keyed with "node_modules/<pkg>"
		key := "node_modules/" + pkgName
		if pkgData, ok := pkgs[key].(map[string]interface{}); ok {
			if vulnerableVersion == "" {
				return true // Package exists, and we don't care about the version
			}
			if version, ok := pkgData["version"].(string); ok && version == vulnerableVersion {
				return true
			}
		}
	}

	return false
}

// checkLockFile reads a single lock file and logs any forbidden packages found within it.
func checkLockFile(path string, packages []shaiHuludPackage) ([]verificationFinding, error) {
	log.Printf("Checking lock file: %s", path)
	content, err := os.ReadFile(path)
	if err != nil {
		log.Printf("Could not read file %s: %v", path, err)
		return nil, nil // Continue walking other files
	}

	var findings []verificationFinding
	for _, pkg := range packages {
		vulnerableVersions := extractVersions(pkg.Version)
		if len(vulnerableVersions) == 0 {
			vulnerableVersions = append(vulnerableVersions, "")
		}

		for _, version := range vulnerableVersions {
			var found bool
			switch {
			case strings.HasSuffix(path, "package-lock.json"):
				found = checkPackageLockJSON(content, pkg.Name, version)
			case strings.HasSuffix(path, "pnpm-lock.yaml"):
				found = checkPnpmLock(content, pkg.Name, version)
			case strings.HasSuffix(path, "yarn.lock"):
				found = checkYarnLock(content, pkg.Name, version)
			}

			if found {
				findings = append(findings, verificationFinding{
					FindingType:  "ForbiddenPackage",
					PackageName:  pkg.Name,
					FoundVersion: version,
					VersionSpec:  pkg.Version,
					FilePath:     path,
					Message:      fmt.Sprintf("Found forbidden package '%s' with version '%s'", pkg.Name, version),
				})
				break // Found a vulnerable version, no need to check other versions for this package.
			}
		}
	}
	return findings, nil
}

// readShaiHuludPackages reads the specified CSV file and returns a slice of shaiHuludPackage structs.
func readShaiHuludPackages(path string) ([]shaiHuludPackage, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	reader := csv.NewReader(file)
	if _, err := reader.Read(); err != nil { // Skip header row
		return nil, err
	}

	var packages []shaiHuludPackage
	for {
		record, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if len(record) >= 2 {
			packages = append(packages, shaiHuludPackage{Name: record[0], Version: record[1]})
		}
	}
	return packages, nil
}

// readLinesToSet reads a file and returns a set of the lines.
func readLinesToSet(path string) (map[string]struct{}, error) {
	file, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return make(map[string]struct{}), nil // File doesn't exist, return empty set
		}
		return nil, err
	}
	defer file.Close()

	set := make(map[string]struct{})
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			set[line] = struct{}{}
		}
	}

	return set, scanner.Err()
}
